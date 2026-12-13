//! Anonymous usage data: asking for it, showing it and handing it to the
//! sender ([`crate::utils::usage_data`]).
//!
//! It is asked for once in a compact consent modal on first start, and stays
//! off until the user explicitly confirms `Continue` with the checkbox ticked.
//! Only the window reports: `--scan`, `--auto-fix` and the background scan
//! never do.

use super::state::App;
use crate::config::AppConfig;
use crate::engine::runner::DiagnosticEngine;
use crate::modules::ModuleStatus;
use crate::utils::crash_log;
use crate::utils::usage_data::{self, CheckRepairCounts, RepairSummary, Report, ScanSummary};
use chrono::Utc;

/// What a report calls a check it does not know.
const OTHER_CHECK: &str = "other";

/// The checks a report may name: the ids of the modules WinMedic is built
/// with, each a word from its source.
///
/// A finding carries the id of its check as text, and one restored from a
/// saved scan carries whatever that file says. So a report never repeats
/// that text: it names a check from this list, or [`OTHER_CHECK`].
fn known_checks() -> Vec<String> {
    DiagnosticEngine::new(&AppConfig::default())
        .modules()
        .iter()
        .map(|module| module.id().to_string())
        .collect()
}

fn check_name<'a>(known: &'a [String], module_id: &str) -> &'a str {
    known
        .iter()
        .find(|check| check.as_str() == module_id)
        .map_or(OTHER_CHECK, String::as_str)
}

impl App {
    /// Whether this build has somewhere to send usage data. Without it the
    /// question is not asked, Settings offers no switch and nothing is sent.
    pub fn offers_usage_data(&self) -> bool {
        self.usage.receiver.is_some()
    }

    /// Open the combined first-start setup modal (automatic update checks +
    /// anonymous usage data when a receiver is configured).
    ///
    /// Both checkboxes start checked (`true`), while `config.share_usage_data`
    /// MUST remain `false` and the deferred startup update check MUST wait
    /// until the user explicitly confirms `Continue`.
    pub fn open_first_start_modal(&mut self) {
        self.usage.question = true;
        self.usage.is_first_start = true;
        self.usage.updates_checked = true;
        self.usage.consent_checked = self.offers_usage_data();
    }

    /// Open the compact `UsageConsent` modal (usage data only, e.g. from
    /// Settings > General) when this build has a receiver.
    ///
    /// The modal checkbox starts checked (`true`), while
    /// `config.share_usage_data` MUST remain `false` until the user explicitly
    /// confirms `Continue`.
    pub fn open_usage_question(&mut self) {
        if self.offers_usage_data() {
            self.usage.question = true;
            self.usage.is_first_start = false;
            self.usage.consent_checked = true;
        }
    }

    /// Update the "Automatically check for updates" checkbox inside the open
    /// first-start modal without persisting or triggering a check yet.
    pub fn set_first_start_updates_checked(&mut self, checked: bool) {
        if self.usage.question && self.usage.is_first_start {
            self.usage.updates_checked = checked;
        }
    }

    /// Update the usage-data checkbox inside the open `UsageConsent` modal
    /// without changing `config.share_usage_data` yet.
    pub fn set_usage_consent_checked(&mut self, checked: bool) {
        if self.usage.question {
            self.usage.consent_checked = checked;
        }
    }

    /// Confirm the first-start / usage-consent modal (`Continue`), persisting
    /// the current checkbox state(s) and running any deferred startup update
    /// check if update checks were kept enabled.
    pub fn confirm_usage_question(&mut self) {
        let share = self.usage.consent_checked;
        let check_updates = self.usage.updates_checked;
        self.finish_usage_modal(share, check_updates);
    }

    /// Answer the usage-consent modal. Only an explicit confirmation with
    /// `share == true` switches reports on; dismissing with `Esc` passes
    /// `false` and leaves `config.share_usage_data = false` (and on first
    /// start also keeps `config.check_for_updates = false` so nothing contacts
    /// GitHub without confirmation).
    pub fn answer_usage_question(&mut self, share: bool) {
        self.finish_usage_modal(share, share);
    }

    fn finish_usage_modal(&mut self, share: bool, check_updates: bool) {
        if !std::mem::take(&mut self.usage.question) {
            return;
        }
        let was_first_start = std::mem::take(&mut self.usage.is_first_start);
        self.usage.preview = None;
        self.config.share_usage_data = share && self.offers_usage_data();
        if was_first_start {
            self.config.check_for_updates = check_updates;
        }
        let unsaved = if self.system_actions.persist_config {
            self.config.save().err()
        } else {
            None
        };
        let said = if was_first_start {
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
        self.status_message = Some(match unsaved {
            None => said.to_string(),
            Some(e) => format!("{said} The choice could not be saved: {e}"),
        });

        let deferred = std::mem::take(&mut self.update.deferred_startup_check);
        if deferred && self.config.check_for_updates {
            self.start_update_check();
        }
        if std::mem::take(&mut self.overlays.deferred_crash_check) {
            self.start_crash_check();
        }
    }

    /// Show the report a scan sends, with the numbers of the last scan: the
    /// same text the sender is handed.
    pub fn open_usage_preview(&mut self) {
        let shown = self.scan_usage_report().shown(
            &self.usage.session,
            Utc::now(),
            &crash_log::windows_build(),
        );
        self.usage.preview = Some(shown);
    }

    pub fn close_usage_preview(&mut self) {
        self.usage.preview = None;
    }

    /// The report of the scan on screen: the check of every finding, the
    /// checks that could not run, the checks that left a part unchecked, and
    /// which check took the longest.
    pub(super) fn scan_usage_report(&self) -> Report {
        let known = known_checks();
        let found: Vec<&str> = self
            .issues
            .iter()
            .map(|issue| check_name(&known, &issue.module_id))
            .collect();
        let failed: Vec<&str> = self
            .module_statuses
            .iter()
            .filter(|status| matches!(status.3, ModuleStatus::Failed(_)))
            .map(|status| check_name(&known, &status.0))
            .collect();
        let not_checked: Vec<&str> = self
            .scan
            .not_checked
            .iter()
            .map(|note| check_name(&known, &note.module_id))
            .collect();
        let slowest_check = self
            .scan
            .module_progress_list
            .iter()
            .filter_map(|module| module.duration.map(|d| (module.id.as_str(), d)))
            .max_by_key(|(_, duration)| *duration)
            .map(|(id, duration)| (check_name(&known, id), duration.as_secs()));
        Report::scan(&ScanSummary {
            advanced: self.config.advanced_mode,
            seconds: self.scan.duration.map_or(0, |duration| duration.as_secs()),
            health: self.scan.health_score,
            found: &found,
            failed_checks: &failed,
            not_checked: &not_checked,
            slowest_check,
        })
    }

    /// The report of the repair run that just ended, or none when it was a
    /// simulation or stopped before doing anything (no finished, failed,
    /// cancelled, or VSS-blocked step).
    pub(super) fn repair_usage_report(&self) -> Option<Report> {
        if self.dry_run || (self.repair.tally.is_empty() && !self.repair.vss_failed) {
            return None;
        }
        let known = known_checks();
        let mut by_check = std::collections::BTreeMap::new();
        for (module_id, counts) in &self.repair.tally {
            let entry: &mut CheckRepairCounts = by_check
                .entry(check_name(&known, module_id).to_string())
                .or_default();
            entry.repaired += counts.repaired;
            entry.failed += counts.failed;
            entry.cancelled += counts.cancelled;
        }
        let slowest =
            self.repair.slowest.as_ref().map(|(module_id, fix, secs)| {
                (check_name(&known, module_id).to_string(), *fix, *secs)
            });
        Some(Report::repair(&RepairSummary {
            advanced: self.config.advanced_mode,
            seconds: self
                .repair
                .started_at
                .map_or(0, |started| started.elapsed().as_secs()),
            selected: self.repair.total_to_fix as u64,
            remaining: self.repair.remaining_on_cancel,
            vss_seconds: self.repair.vss_seconds,
            vss_failed: self.repair.vss_failed,
            by_check,
            slowest,
            failed_fix: self.repair.last_failed,
            cancelled_fix: self.repair.cancelled_fix,
        }))
    }

    /// Hand `report` to the sender, if the user said yes and there is a
    /// receiver. Every other path ends here without a word leaving the PC.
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
        (self.system_actions.send_usage_data)(receiver, sent.to_string());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::utils::usage_data::Receiver;

    pub(crate) const RECEIVER: Receiver = Receiver {
        where_it_goes: "To an example server in Germany, which does not store your IP address.",
        url: "https://usage.example.test/api/v0/events",
        app_key: "A-EU-0000000000",
    };

    fn issue(id: &str, module: &str) -> Issue {
        Issue::new(
            id,
            module,
            "'Logitech BRIO' has no driver",
            "Devices",
            Severity::Warning,
            RiskScore::Low,
            r"C:\Users\Bob\AppData is full",
            r"Device: USB\VID_046D",
            "fix",
            vec![],
        )
    }

    fn asked() -> App {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.open_usage_question();
        app
    }

    #[test]
    fn first_start_opens_easy_mode_with_usage_consent_modal_and_keeps_sharing_off() {
        use crate::app::ScanState;
        use crate::config::ConfigStatus;

        let app = App::opening(AppConfig::default(), ConfigStatus::Missing, None, false);
        assert!(!app.config.advanced_mode, "first start opens in Easy mode");
        assert!(
            !app.config.share_usage_data,
            "privacy invariant: share_usage_data must remain false before Continue"
        );
        if app.offers_usage_data() {
            assert!(app.usage.question);
            assert!(
                app.usage.consent_checked,
                "consent checkbox starts checked in the modal"
            );
        }

        // Not a first start when a saved scan exists or config is loaded/corrupt.
        let scan = ScanState::new(0, Vec::new(), Vec::new(), None);
        for (status, saved) in [
            (ConfigStatus::Missing, Some(scan.clone())),
            (ConfigStatus::Loaded, None),
            (ConfigStatus::Loaded, Some(scan)),
            (
                ConfigStatus::Corrupt {
                    error: "malformed".to_string(),
                    quarantined: None,
                },
                None,
            ),
            (
                ConfigStatus::LeftInPlace {
                    error: "malformed".to_string(),
                },
                None,
            ),
        ] {
            let app = App::opening(AppConfig::default(), status, saved, false);
            assert!(!app.usage.question);
            assert!(!app.config.share_usage_data);
        }
    }

    #[test]
    fn usage_consent_continue_saves_checkbox_state_and_esc_leaves_sharing_off() {
        // Default checkbox is checked; before Continue, share_usage_data is still false.
        let mut app = asked();
        assert!(app.usage.question);
        assert!(app.usage.consent_checked);
        assert!(!app.config.share_usage_data);

        // Unchecking and clicking Continue saves false.
        app.set_usage_consent_checked(false);
        assert!(!app.usage.consent_checked);
        assert!(!app.config.share_usage_data);
        app.confirm_usage_question();
        assert!(!app.usage.question);
        assert!(!app.config.share_usage_data);

        // Leaving checked and clicking Continue saves true.
        let mut app = asked();
        assert!(app.usage.consent_checked);
        app.confirm_usage_question();
        assert!(!app.usage.question);
        assert!(app.config.share_usage_data);

        // Esc closes with false even when the checkbox is checked.
        let mut app = asked();
        assert!(app.usage.consent_checked);
        crate::app::handle_key(&mut app, crate::app::Key::Esc);
        assert!(!app.usage.question);
        assert!(!app.usage.is_first_start);
        assert!(!app.config.share_usage_data);
    }

    #[test]
    fn first_start_modal_persists_both_choices_and_defers_startup_update_check() {
        use crate::config::ConfigStatus;

        // Opening on first start opens the combined modal with both boxes checked
        // while keeping share_usage_data false and deferring the startup update check.
        let mut app = App::opening(AppConfig::default(), ConfigStatus::Missing, None, false);
        assert!(app.usage.question);
        assert!(app.usage.is_first_start);
        assert!(app.usage.updates_checked);
        assert!(!app.config.share_usage_data);

        // Calling start_update_check while first-start modal is open defers it.
        app.start_update_check();
        assert!(app.update.deferred_startup_check);

        // Unticking updates and confirming saves check_for_updates=false and clears deferred check.
        app.set_first_start_updates_checked(false);
        app.set_usage_consent_checked(true);
        app.confirm_usage_question();
        assert!(!app.usage.question);
        assert!(!app.usage.is_first_start);
        assert!(!app.config.check_for_updates);
        assert_eq!(app.config.share_usage_data, app.offers_usage_data());
        assert!(!app.update.deferred_startup_check);

        // Pressing Esc on first start closes with both updates and usage data off.
        let mut app = App::opening(AppConfig::default(), ConfigStatus::Missing, None, false);
        app.start_update_check();
        assert!(app.update.deferred_startup_check);
        crate::app::handle_key(&mut app, crate::app::Key::Esc);
        assert!(!app.usage.question);
        assert!(!app.config.check_for_updates);
        assert!(!app.config.share_usage_data);
        assert!(!app.update.deferred_startup_check);

        // Opening usage consent from Settings leaves check_for_updates untouched on Esc.
        let mut app = asked();
        app.config.check_for_updates = true;
        crate::app::handle_key(&mut app, crate::app::Key::Esc);
        assert!(app.config.check_for_updates);
        assert!(!app.config.share_usage_data);
    }

    #[test]
    fn only_a_yes_switches_the_reports_on() {
        let mut app = asked();
        app.answer_usage_question(false);
        assert!(!app.usage.question);
        assert!(!app.config.share_usage_data);

        let mut app = asked();
        app.answer_usage_question(true);
        assert!(!app.usage.question);
        assert!(app.config.share_usage_data);
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|said| said.contains("Settings > General"))
        );

        // No question on screen: nothing to answer.
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.answer_usage_question(true);
        assert!(!app.config.share_usage_data);
    }

    /// A build without a receiver cannot be talked into sending.
    #[test]
    fn without_a_receiver_nothing_is_on_and_nothing_is_sent() {
        let mut app = App::new();
        app.usage.receiver = None;
        assert!(!app.offers_usage_data());
        app.usage.question = true;
        app.answer_usage_question(true);
        assert!(!app.config.share_usage_data);

        // Switched on by hand in config.json.
        app.config.share_usage_data = true;
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert_eq!(app.usage.last_report, None);
    }

    #[test]
    fn nothing_is_reported_until_the_user_said_yes() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert_eq!(app.usage.last_report, None);

        app.config.share_usage_data = true;
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert!(app.usage.last_report.is_some());
    }

    /// The names a finding carries, in its id, its title and its details,
    /// stay on the PC: a report has the check's own word and a count.
    #[test]
    fn a_report_names_checks_and_counts_and_nothing_of_the_pc() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.config.share_usage_data = true;
        app.issues = vec![
            issue(r"dev_problem_USB\VID_046D", "devices"),
            issue("dev_problem_other", "devices"),
            issue("dns", "network"),
        ];
        app.scan.health_score = 70;
        app.scan.duration = Some(std::time::Duration::from_secs(74));
        if let Some(status) = app.module_statuses.first_mut() {
            status.3 = ModuleStatus::Failed(r"C:\Users\Bob could not be read".to_string());
        }
        let failed_check = app.module_statuses[0].0.clone();

        let report = app.scan_usage_report();
        app.report_usage(report);
        let sent = app.usage.last_report.clone().unwrap();
        let json: serde_json::Value = serde_json::from_str(&sent).unwrap();
        let props = &json[0]["props"];
        assert_eq!(props["findings"], 3);
        assert_eq!(props["found_devices"], 2);
        assert_eq!(props["found_network"], 1);
        assert_eq!(props["health"], 70);
        assert_eq!(props["seconds"], 74);
        assert_eq!(props[format!("check_failed_{failed_check}")], 1);
        for private in ["Logitech", "VID_046D", "Bob", "Users", "AppData"] {
            assert!(!sent.contains(private), "{private} is in {sent}");
        }
        for name in [std::env::var("USERNAME"), std::env::var("COMPUTERNAME")]
            .into_iter()
            .flatten()
            .filter(|name| name.len() > 3)
        {
            assert!(!sent.contains(&name), "{name} is in {sent}");
        }
    }

    /// A saved scan is a file anyone can edit, and a finding in it names its
    /// check as free text. A report repeats none of it.
    #[test]
    fn a_check_the_build_does_not_know_is_reported_as_other() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.config.share_usage_data = true;
        app.issues = vec![
            issue("a", r"C:\Users\Bob"),
            issue("b", "DESKTOP-BOB"),
            issue("c", "network"),
        ];
        app.repair.tally.insert(
            "DESKTOP-BOB".to_string(),
            CheckRepairCounts {
                repaired: 1,
                failed: 0,
                cancelled: 0,
            },
        );
        app.repair.tally.insert(
            r"C:\Users\Bob".to_string(),
            CheckRepairCounts {
                repaired: 0,
                failed: 2,
                cancelled: 0,
            },
        );

        for report in [app.scan_usage_report(), app.repair_usage_report().unwrap()] {
            app.report_usage(report);
            let sent = app.usage.last_report.take().unwrap();
            assert!(!sent.contains("Bob") && !sent.contains("BOB"), "{sent}");
            assert!(sent.contains("_other\""), "{sent}");
        }
        assert!(
            known_checks()
                .iter()
                .all(|check| check.chars().all(|c| c.is_ascii_lowercase() || c == '_')),
            "{:?}",
            known_checks()
        );
    }

    /// The receiver drops a report whose number is older than a week.
    #[test]
    fn a_window_open_for_days_gets_a_new_number() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.config.share_usage_data = true;
        let first = app.usage.session.clone();

        let report = app.scan_usage_report();
        app.report_usage(report);
        assert!(app.usage.last_report.as_ref().unwrap().contains(&first));

        app.usage.session_since = Utc::now() - chrono::Duration::days(2);
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert_ne!(app.usage.session, first);
        assert!(!app.usage.last_report.as_ref().unwrap().contains(&first));
    }

    /// The preview is the report itself, for the scan on screen.
    #[test]
    fn show_what_is_sent_shows_the_report_of_the_last_scan() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.issues = vec![issue("dns", "network")];
        app.open_usage_preview();
        let shown = app.usage.preview.clone().unwrap();
        let json: serde_json::Value = serde_json::from_str(&shown).unwrap();
        assert_eq!(json[0]["eventName"], "scan");
        assert_eq!(json[0]["props"]["found_network"], 1);
        assert_eq!(json[0]["sessionId"], app.usage.session.as_str());

        app.close_usage_preview();
        assert_eq!(app.usage.preview, None);
    }

    #[test]
    fn a_simulation_and_an_empty_run_report_no_repair() {
        let mut app = App::new();
        assert!(app.repair_usage_report().is_none());

        app.repair.tally.insert(
            "network".to_string(),
            CheckRepairCounts {
                repaired: 1,
                failed: 0,
                cancelled: 0,
            },
        );
        app.dry_run = true;
        assert!(app.repair_usage_report().is_none());
        app.dry_run = false;
        assert!(app.repair_usage_report().is_some());
    }
}
