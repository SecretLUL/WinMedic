//! Anonymous usage data: asking for it, showing it and handing it to the
//! sender ([`crate::utils::usage_data`]).
//!
//! It is asked for once in a compact consent modal on first start, and stays
//! off until the user explicitly confirms `Continue` with the checkbox ticked.
//! Only the window reports: `--scan` and `--auto-fix` never do.

use super::state::{App, UsageConsentState};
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

    /// State of the first-start / usage-consent modal if currently open.
    pub fn usage_consent(&self) -> Option<&UsageConsentState> {
        self.modals.usage_consent.as_ref()
    }

    /// True while the first-start setup modal is open.
    pub fn is_first_start_modal_open(&self) -> bool {
        self.modals
            .usage_consent
            .as_ref()
            .is_some_and(|consent| consent.is_first_start)
    }

    /// Text of the "Show what is sent" usage preview modal if currently open.
    pub fn usage_preview(&self) -> Option<&str> {
        self.modals.usage_preview.as_deref()
    }

    /// Open the combined first-start setup modal (automatic update checks +
    /// anonymous usage data when a receiver is configured).
    ///
    /// The update box starts ticked, the usage-data box does not: a box
    /// somebody else ticked is no consent. `config.share_usage_data` MUST
    /// remain `false` and the deferred startup update check MUST wait until
    /// the user explicitly confirms `Continue`.
    pub fn open_first_start_modal(&mut self) {
        self.modals.usage_consent = Some(UsageConsentState {
            is_first_start: true,
            updates_checked: true,
            consent_checked: false,
        });
    }

    /// Open the compact `UsageConsent` modal (usage data only, e.g. from
    /// Settings > General) when this build has a receiver.
    ///
    /// The checkbox starts ticked, because the user has just switched the
    /// setting on. `config.share_usage_data` MUST remain `false` until they
    /// confirm `Continue`.
    pub fn open_usage_question(&mut self) {
        if self.offers_usage_data() {
            self.modals.usage_consent = Some(UsageConsentState {
                is_first_start: false,
                updates_checked: true,
                consent_checked: true,
            });
        }
    }

    /// Update the "Automatically check for updates" checkbox inside the open
    /// first-start modal without persisting or triggering a check yet.
    pub fn set_first_start_updates_checked(&mut self, checked: bool) {
        if let Some(consent) = self.modals.usage_consent.as_mut()
            && consent.is_first_start
        {
            consent.updates_checked = checked;
        }
    }

    /// Update the usage-data checkbox inside the open `UsageConsent` modal
    /// without changing `config.share_usage_data` yet.
    pub fn set_usage_consent_checked(&mut self, checked: bool) {
        if let Some(consent) = self.modals.usage_consent.as_mut() {
            consent.consent_checked = checked;
        }
    }

    /// Confirm the first-start / usage-consent modal (`Continue`), persisting
    /// the current checkbox state(s) and running any deferred startup update
    /// check if update checks were kept enabled.
    pub fn confirm_usage_question(&mut self) {
        let Some(consent) = self.modals.usage_consent else {
            return;
        };
        self.finish_usage_modal(consent.consent_checked, consent.updates_checked);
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
        let Some(consent) = self.modals.usage_consent.take() else {
            return;
        };
        let was_first_start = consent.is_first_start;
        self.modals.usage_preview = None;
        self.config.share_usage_data = share && self.offers_usage_data();
        if was_first_start {
            self.config.check_for_updates = check_updates;
        }
        let unsaved = if self.host.persistence_enabled() {
            self.host.save_config(&self.config).err()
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
        self.modals.usage_preview = Some(shown);
    }

    pub fn close_usage_preview(&mut self) {
        self.modals.usage_preview = None;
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
            health: self.health_score(),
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
        self.host.send_usage_data(receiver, sent.to_string());
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::app::ScanState;
    use crate::config::ConfigStatus;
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
    fn first_start_and_usage_consent_gate_invariants() {
        // 1. First start opens Easy mode with combined modal, keeps sharing off, defers update check.
        let mut app = App::opening(
            AppConfig::default(),
            ConfigStatus::Missing,
            None,
            std::sync::Arc::new(crate::app::InertDesktopHost),
        );
        assert!(!app.config.advanced_mode && !app.config.share_usage_data);
        let consent = app.usage_consent().expect("first-start modal open");
        assert!(consent.is_first_start && consent.updates_checked && !consent.consent_checked);
        app.start_update_check();
        app.start_crash_check();
        assert!(app.update.deferred_startup_check && app.overlays.deferred_crash_check);

        app.set_first_start_updates_checked(false);
        app.set_usage_consent_checked(true);
        app.confirm_usage_question();
        assert!(app.usage_consent().is_none() && !app.is_first_start_modal_open());
        assert!(!app.config.check_for_updates && !app.update.deferred_startup_check);
        assert!(!app.overlays.deferred_crash_check);
        assert_eq!(app.config.share_usage_data, app.offers_usage_data());

        // On a first start nobody has asked for it yet: Continue alone shares nothing.
        let mut untouched = App::opening(
            AppConfig::default(),
            ConfigStatus::Missing,
            None,
            std::sync::Arc::new(crate::app::InertDesktopHost),
        );
        untouched.usage.receiver = Some(RECEIVER);
        untouched.confirm_usage_question();
        assert!(untouched.config.check_for_updates && !untouched.config.share_usage_data);

        // 2. Esc on first start turns both updates and usage data off and clears deferred check.
        let mut esc_first = App::opening(
            AppConfig::default(),
            ConfigStatus::Missing,
            None,
            std::sync::Arc::new(crate::app::InertDesktopHost),
        );
        esc_first.start_update_check();
        crate::app::handle_key(&mut esc_first, crate::app::Key::Esc);
        assert!(esc_first.usage_consent().is_none() && !esc_first.is_first_start_modal_open());
        assert!(!esc_first.config.check_for_updates && !esc_first.config.share_usage_data);
        assert!(!esc_first.update.deferred_startup_check);

        // 3. Non-first-start openings never trigger the modal or enable sharing.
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
            let a = App::opening(
                AppConfig::default(),
                status,
                saved,
                std::sync::Arc::new(crate::app::InertDesktopHost),
            );
            assert!(a.usage_consent().is_none() && !a.config.share_usage_data);
        }

        // 4. Settings usage modal: checkbox persists on Continue; Esc declines without touching updates.
        let mut uncheck = asked();
        assert!(
            uncheck.usage_consent().is_some_and(|c| c.consent_checked)
                && !uncheck.config.share_usage_data
        );
        uncheck.set_usage_consent_checked(false);
        uncheck.confirm_usage_question();
        assert!(uncheck.usage_consent().is_none() && !uncheck.config.share_usage_data);

        let mut accept = asked();
        accept.confirm_usage_question();
        assert!(accept.usage_consent().is_none() && accept.config.share_usage_data);

        let mut esc_settings = asked();
        esc_settings.config.check_for_updates = true;
        crate::app::handle_key(&mut esc_settings, crate::app::Key::Esc);
        assert!(esc_settings.usage_consent().is_none() && !esc_settings.config.share_usage_data);
        assert!(esc_settings.config.check_for_updates);

        // 5. answer_usage_question requires an active question and only `true` enables sharing.
        let mut no = asked();
        no.answer_usage_question(false);
        assert!(no.usage_consent().is_none() && !no.config.share_usage_data);
        let mut yes = asked();
        yes.answer_usage_question(true);
        assert!(
            yes.usage_consent().is_none()
                && yes.config.share_usage_data
                && yes.status_message.is_some()
        );
        let mut idle = App::new();
        idle.usage.receiver = Some(RECEIVER);
        idle.answer_usage_question(true);
        assert!(!idle.config.share_usage_data);
    }

    fn counts(repaired: u64, failed: u64, cancelled: u64) -> CheckRepairCounts {
        CheckRepairCounts {
            repaired,
            failed,
            cancelled,
        }
    }

    #[test]
    fn receiver_consent_and_real_repair_gates() {
        // Without a receiver, nothing is offered, enabled, or sent even if toggled in config.
        let mut no_recv = App::new();
        no_recv.usage.receiver = None;
        assert!(!no_recv.offers_usage_data());
        no_recv.open_first_start_modal();
        no_recv.answer_usage_question(true);
        assert!(!no_recv.config.share_usage_data);
        no_recv.config.share_usage_data = true;
        let report = no_recv.scan_usage_report();
        no_recv.report_usage(report);
        assert_eq!(no_recv.usage.last_report, None);

        // With a receiver, consent is required before sending.
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert_eq!(app.usage.last_report, None);
        app.config.share_usage_data = true;
        let report = app.scan_usage_report();
        app.report_usage(report);
        assert!(app.usage.last_report.is_some());

        // Empty and dry-run repairs produce no repair report; real non-empty repairs do.
        assert!(app.repair_usage_report().is_none());
        app.repair.tally.insert("network".into(), counts(1, 0, 0));
        app.dry_run = true;
        assert!(app.repair_usage_report().is_none());
        app.dry_run = false;
        assert!(app.repair_usage_report().is_some());
    }

    #[test]
    fn reports_redact_pc_data_map_unknown_checks_to_other_and_match_preview() {
        let mut app = App::new();
        app.usage.receiver = Some(RECEIVER);
        app.config.share_usage_data = true;
        app.issues = vec![
            issue(r"dev_problem_USB\VID_046D", "devices"),
            issue("dev_problem_other", "devices"),
            issue("dns", "network"),
        ];
        app.scan.duration = Some(std::time::Duration::from_secs(74));
        if let Some(status) = app.module_statuses.first_mut() {
            status.3 = ModuleStatus::Failed(r"C:\Users\Bob could not be read".into());
        }
        let failed_check = app.module_statuses[0].0.clone();

        // Preview matches the exact report structure and closes cleanly.
        app.open_usage_preview();
        let preview = app.usage_preview().expect("preview open").to_string();
        let pjson: serde_json::Value = serde_json::from_str(&preview).unwrap();
        assert_eq!(pjson[0]["eventName"], "scan");
        assert_eq!(pjson[0]["props"]["found_network"], 1);
        assert_eq!(pjson[0]["sessionId"], app.usage.session.as_str());
        app.close_usage_preview();
        assert_eq!(app.usage_preview(), None);

        let report = app.scan_usage_report();
        app.report_usage(report);
        let sent = app.usage.last_report.clone().unwrap();
        let props = &serde_json::from_str::<serde_json::Value>(&sent).unwrap()[0]["props"];
        for (k, v) in [
            ("findings", 3),
            ("found_devices", 2),
            ("found_network", 1),
            ("health", 70),
            ("seconds", 74),
        ] {
            assert_eq!(props[k], v, "prop {k}");
        }
        assert_eq!(props[format!("check_failed_{failed_check}")], 1);
        for private in ["Logitech", "VID_046D", "Bob", "Users", "AppData"] {
            assert!(!sent.contains(private), "{private} leaked in {sent}");
        }
        for env_name in [std::env::var("USERNAME"), std::env::var("COMPUTERNAME")]
            .into_iter()
            .flatten()
            .filter(|n| n.len() > 3)
        {
            assert!(!sent.contains(&env_name), "{env_name} leaked in {sent}");
        }

        // Tampered/unknown check IDs in scan and repair tallies collapse to `_other`.
        app.issues = vec![
            issue("a", r"C:\Users\Bob"),
            issue("b", "DESKTOP-BOB"),
            issue("c", "network"),
        ];
        app.repair
            .tally
            .insert("DESKTOP-BOB".into(), counts(1, 0, 0));
        app.repair
            .tally
            .insert(r"C:\Users\Bob".into(), counts(0, 2, 0));
        for report in [app.scan_usage_report(), app.repair_usage_report().unwrap()] {
            app.report_usage(report);
            let raw = app.usage.last_report.take().unwrap();
            assert!(!raw.contains("Bob") && !raw.contains("BOB"), "{raw}");
            assert!(raw.contains("_other\""), "{raw}");
        }
        assert!(
            known_checks()
                .iter()
                .all(|c| c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'))
        );

        // Session ID rotates after two days.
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
}
