use super::BackgroundEvent;
use super::state::{App, SafetyFocus, SettingInput};
use crate::config::{AppConfig, SettingId};
use crate::utils::background_task::helper_schedule;
use std::time::Duration;

/// One page of the Settings view.
///
/// The view showed every setting, the backups, the restore points, the
/// activity and the log folder at once, which in Easy mode's fixed window was
/// two columns of small print. Now it shows one of these at a time, picked
/// from a list on the left, as the Settings of Windows do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPage {
    /// What a repair does before and while it changes something.
    Repairs,
    /// The way back: registry backups and restore points.
    Undo,
    /// What a scan reports, the background scan, the archived findings.
    Scans,
    /// What WinMedic did, and where it is written down.
    Logs,
    /// Updates, and removing WinMedic.
    General,
}

impl SettingsPage {
    /// Every page, in the order the list on the left names them.
    pub const ALL: [Self; 5] = [
        Self::Repairs,
        Self::Undo,
        Self::Scans,
        Self::Logs,
        Self::General,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Repairs => "Repairs",
            Self::Undo => "Undo changes",
            Self::Scans => "Scans",
            Self::Logs => "Logs",
            Self::General => "General",
        }
    }

    /// One line under the title: what the page is for.
    pub fn summary(self) -> &'static str {
        match self {
            Self::Repairs => "What WinMedic does before and while it repairs.",
            Self::Undo => "Take back what a repair changed.",
            Self::Scans => "What a scan reports, and when it runs.",
            Self::Logs => "What WinMedic did on this PC.",
            Self::General => "Updates, and removing WinMedic.",
        }
    }

    /// The settings the page shows, top to bottom.
    ///
    /// Every page but [`Self::Undo`] has at least one, which is what lets the
    /// page on screen follow from where the keyboard is
    /// ([`App::settings_page`]).
    pub fn settings(self) -> &'static [SettingId] {
        match self {
            Self::Repairs => &[
                SettingId::CreateVssBeforeRepair,
                SettingId::AutoBackupRegistry,
                SettingId::AutoRestartServices,
            ],
            Self::Undo => &[],
            Self::Scans => &[
                SettingId::TempCleanThresholdMb,
                SettingId::MaxEventLogHours,
                SettingId::HelperEnabled,
                SettingId::HelperFrequencyHours,
            ],
            Self::Logs => &[SettingId::VerboseLogging],
            Self::General => &[SettingId::CheckForUpdates, SettingId::ShareUsageData],
        }
    }

    /// The page that shows setting `id`.
    pub fn of_setting(id: SettingId) -> Self {
        match id {
            SettingId::CreateVssBeforeRepair
            | SettingId::AutoBackupRegistry
            | SettingId::AutoRestartServices => Self::Repairs,
            SettingId::TempCleanThresholdMb
            | SettingId::MaxEventLogHours
            | SettingId::HelperEnabled
            | SettingId::HelperFrequencyHours => Self::Scans,
            SettingId::VerboseLogging => Self::Logs,
            SettingId::CheckForUpdates | SettingId::ShareUsageData => Self::General,
        }
    }
}

impl App {
    /// Currently selected setting as a typed [`SettingId`].
    pub fn selected_setting(&self) -> SettingId {
        SettingId::from_index(self.selected_setting_index)
            .unwrap_or(SettingId::CreateVssBeforeRepair)
    }

    /// Select setting `id` by typed [`SettingId`].
    pub fn select_setting(&mut self, id: SettingId) {
        self.selected_setting_index = id.index();
    }

    /// The settings `page` shows in this build: all of
    /// [`SettingsPage::settings`], but the switch for usage data only when
    /// there is somewhere to send it.
    pub fn settings_on(&self, page: SettingsPage) -> Vec<SettingId> {
        page.settings()
            .iter()
            .copied()
            .filter(|id| *id != SettingId::ShareUsageData || self.offers_usage_data())
            .collect()
    }

    /// Every setting in the order the arrow keys walk them: page by page,
    /// top to bottom, which is the order they are drawn in.
    fn settings_in_order(&self) -> Vec<SettingId> {
        SettingsPage::ALL
            .into_iter()
            .flat_map(|page| self.settings_on(page))
            .collect()
    }

    /// The page of the Settings view on screen: the one the keyboard is on.
    ///
    /// Not kept beside the selection but read from it, so the two cannot
    /// part: Enter and Space change the selected setting, and one on a page
    /// that is not shown would be changed unseen.
    pub fn settings_page(&self) -> SettingsPage {
        if self.backups_focused() {
            SettingsPage::Undo
        } else {
            SettingsPage::of_setting(self.selected_setting())
        }
    }

    /// Turn to `page`, as a click on its name does. The keyboard goes with
    /// it: to the backup list on [`SettingsPage::Undo`], otherwise to the
    /// page's first setting, unless it is on that page already.
    pub fn open_settings_page(&mut self, page: SettingsPage) {
        if page == self.settings_page() {
            return;
        }
        match page.settings().first() {
            Some(&first) => {
                self.safety_focus = SafetyFocus::Settings;
                self.select_setting(first);
            }
            None => self.safety_focus = SafetyFocus::Backups,
        }
    }

    /// The page below the one on screen in the list, and the first after the
    /// last.
    pub fn next_settings_page(&mut self) {
        self.step_settings_page(1);
    }

    pub fn prev_settings_page(&mut self) {
        self.step_settings_page(SettingsPage::ALL.len() - 1);
    }

    fn step_settings_page(&mut self, by: usize) {
        let pages = SettingsPage::ALL;
        let at = pages
            .iter()
            .position(|page| *page == self.settings_page())
            .unwrap_or(0);
        self.open_settings_page(pages[(at + by) % pages.len()]);
    }

    pub fn next_setting(&mut self) {
        self.step_setting(1);
    }

    pub fn prev_setting(&mut self) {
        self.step_setting(self.settings_in_order().len() - 1);
    }

    /// Move through the settings in the order they are drawn, from the last
    /// of a page to the first of the next one, which turns the page.
    fn step_setting(&mut self, by: usize) {
        let order = self.settings_in_order();
        let current = self.selected_setting();
        let at = order.iter().position(|id| *id == current).unwrap_or(0);
        self.select_setting(order[(at + by) % order.len()]);
    }

    /// Usage data is switched on by the question's Yes and by nothing
    /// else, so that whoever agrees has read where it goes. Switching it on
    /// here opens that page; switching it off needs no page.
    fn asks_before_sharing(&mut self) -> bool {
        let asks =
            self.selected_setting() == SettingId::ShareUsageData && !self.config.share_usage_data;
        if asks && self.offers_usage_data() {
            self.usage_question = true;
        }
        asks
    }

    /// One line under a page's title: what the page is for.
    pub fn settings_summary(&self, page: SettingsPage) -> &'static str {
        if page == SettingsPage::General && self.offers_usage_data() {
            "Updates, usage data, and removing WinMedic."
        } else {
            page.summary()
        }
    }

    pub fn toggle_current_setting(&mut self) {
        if self.asks_before_sharing() {
            return;
        }
        let id = self.selected_setting();
        let changed = if id.is_numeric() {
            self.config.adjust_id(id, true)
        } else {
            self.config.toggle_id(id)
        };
        if changed {
            self.apply_config_change(id);
        }
    }

    pub fn adjust_current_setting(&mut self, increase: bool) {
        if self.asks_before_sharing() {
            return;
        }
        let id = self.selected_setting();
        if self.config.adjust_id(id, increase) {
            self.apply_config_change(id);
        }
    }

    /// Open a numeric input modal for threshold settings, or toggle boolean settings.
    pub fn open_setting_input(&mut self) {
        match self.selected_setting() {
            SettingId::TempCleanThresholdMb => {
                self.setting_input = Some(SettingInput {
                    setting_id: SettingId::TempCleanThresholdMb,
                    setting_name: "Temp file threshold".to_string(),
                    unit: "MB".to_string(),
                    min_value: 0,
                    max_value: 1_000_000,
                    buffer: self.config.temp_clean_threshold_mb.to_string(),
                    error_msg: None,
                });
            }
            SettingId::MaxEventLogHours => {
                self.setting_input = Some(SettingInput {
                    setting_id: SettingId::MaxEventLogHours,
                    setting_name: "Event log analysis window".to_string(),
                    unit: "Hours (h)".to_string(),
                    min_value: 1,
                    max_value: 8760,
                    buffer: self.config.max_event_log_hours.to_string(),
                    error_msg: None,
                });
            }
            SettingId::HelperFrequencyHours => {
                self.setting_input = Some(SettingInput {
                    setting_id: SettingId::HelperFrequencyHours,
                    setting_name: "WinMedicHelper scan frequency".to_string(),
                    unit: "Hours (h)".to_string(),
                    min_value: 1,
                    max_value: 720,
                    buffer: self.config.helper_frequency_hours.to_string(),
                    error_msg: None,
                });
            }
            _ => {
                self.toggle_current_setting();
            }
        }
    }

    /// Validate and apply the value in the active setting input modal.
    pub fn submit_setting_input(&mut self) -> bool {
        let Some(input) = self.setting_input.as_mut() else {
            return false;
        };

        let trimmed = input.buffer.trim();
        if trimmed.is_empty() {
            input.error_msg = Some("Value cannot be empty.".to_string());
            return false;
        }

        let Ok(val) = trimmed.parse::<u64>() else {
            input.error_msg = Some("Please enter a valid positive whole number.".to_string());
            return false;
        };

        if val < input.min_value || val > input.max_value {
            input.error_msg = Some(format!(
                "Value must be between {} and {}.",
                input.min_value, input.max_value
            ));
            return false;
        }

        if input.setting_id == SettingId::HelperFrequencyHours
            && helper_schedule(val as u32).is_none()
        {
            input.error_msg = Some(
                "Task Scheduler repeats every 1-23 hours or every whole number of days (24, 48, 72 ...)."
                    .to_string(),
            );
            return false;
        }

        let id = input.setting_id;
        match id {
            SettingId::TempCleanThresholdMb => {
                self.config.temp_clean_threshold_mb = val;
            }
            SettingId::MaxEventLogHours => {
                self.config.max_event_log_hours = val as u32;
            }
            SettingId::HelperFrequencyHours => {
                self.config.helper_frequency_hours = val as u32;
            }
            _ => {}
        }

        self.setting_input = None;
        self.apply_config_change(id);
        true
    }

    /// Close the active setting input modal without applying changes.
    pub fn cancel_setting_input(&mut self) {
        self.setting_input = None;
    }

    /// Switch between Easy and Advanced mode — F7, as in a BIOS setup screen
    /// — and remember the choice for the next start.
    ///
    /// Only what the Scan & Repair page draws changes. The findings, their
    /// ticks and the filters stay as they are, so switching back and forth
    /// loses nothing.
    pub fn toggle_advanced_mode(&mut self) {
        self.config.advanced_mode = !self.config.advanced_mode;
        let mode = if self.config.advanced_mode {
            "Advanced mode: every finding with its details, the filters and the logs"
        } else {
            "Easy mode: only what needs doing"
        };
        let unsaved = if self.system_actions.persist_config {
            self.config.save().err()
        } else {
            None
        };
        self.status_message = Some(match unsaved {
            None => format!("{mode}. F7 switches back."),
            Some(e) => format!("{mode}. The choice could not be saved: {e}"),
        });
    }

    /// Persist the config, bring Windows in line with `id`, and rebuild the
    /// engine so modules pick up new thresholds on the next scan.
    fn apply_config_change(&mut self, id: SettingId) {
        let message = if !self.system_actions.persist_config {
            "Setting changed.".to_string()
        } else {
            match self.config.save() {
                Ok(()) => format!("Setting saved: {}", AppConfig::config_path().display()),
                Err(e) => format!("Setting could not be saved: {}", e),
            }
        };

        // Only the setting that changed is synced. Re-registering the task on
        // every change blocked the window on schtasks and, with no /ST, restarted
        // the helper's schedule each time.
        let needs_sync = match id {
            SettingId::HelperEnabled => Some((
                self.config.helper_enabled,
                self.config.helper_frequency_hours,
            )),
            SettingId::HelperFrequencyHours if self.config.helper_enabled => {
                Some((true, self.config.helper_frequency_hours))
            }
            _ => None,
        };
        if let Some((enabled, frequency_hours)) = needs_sync {
            let sync = self.system_actions.sync_helper_task;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                self.status_message = Some(message.clone());
                let tx = self.bg_tx.clone();
                handle.spawn(async move {
                    let blocking =
                        tokio::task::spawn_blocking(move || sync(enabled, frequency_hours));
                    let result = match tokio::time::timeout(Duration::from_secs(30), blocking).await
                    {
                        Ok(Ok(res)) => res,
                        Ok(Err(_)) => {
                            Err("background scan task sync stopped unexpectedly".to_string())
                        }
                        Err(_) => Err("background scan task sync timed out".to_string()),
                    };
                    let _ = tx.send(BackgroundEvent::HelperTaskSynced {
                        setting_id: id,
                        requested_enabled: enabled,
                        base_message: message,
                        result,
                    });
                });
            } else {
                let result = sync(enabled, frequency_hours);
                self.finish_helper_task_sync(id, enabled, message, result);
            }
        } else {
            self.status_message = Some(message);
        }

        // The running scan or repair keeps the engine it started with. The
        // new one is built when it ends: left at that, the modules kept the
        // old settings until another one was changed (#263).
        if self.is_busy() {
            self.settings_changed_while_busy = true;
            return;
        }

        self.rebuild_engine();
        let (progress, statuses) = Self::module_lists(&self.engine);
        self.module_progress_list = progress;
        // Preserve per-module scan badges (`Passed`, `Failed`, etc.) across
        // setting changes even after a clean scan where `issues.is_empty()`.
        self.module_statuses = Self::reconcile_module_statuses(&statuses, &self.module_statuses);
    }

    pub(super) fn finish_helper_task_sync(
        &mut self,
        id: SettingId,
        requested_enabled: bool,
        mut message: String,
        synced: Result<(), String>,
    ) {
        match synced {
            // A background scan that could not be set up is off, and the
            // setting says so: left on, every start of the window tried again.
            Err(e)
                if id == SettingId::HelperEnabled
                    && requested_enabled
                    && self.config.helper_enabled =>
            {
                self.config.helper_enabled = false;
                message = format!("The background scan stays off: {e}");
                if self.system_actions.persist_config
                    && let Err(save) = self.config.save()
                {
                    message = format!("{message} The setting could not be saved: {save}");
                }
            }
            Err(e) => message = format!("{message} - but Windows was not updated: {e}"),
            Ok(()) => {}
        }
        self.status_message = Some(message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mode_switch_flips_and_says_so_without_touching_the_findings() {
        let mut app = App::new();
        app.config.advanced_mode = false;
        let tab = app.active_tab;

        app.toggle_advanced_mode();
        assert!(app.config.advanced_mode);
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Advanced mode"))
        );

        app.toggle_advanced_mode();
        assert!(!app.config.advanced_mode);
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Easy mode"))
        );
        assert_eq!(app.active_tab, tab, "switching modes is not navigation");
    }

    #[test]
    fn setting_navigation_wraps_in_both_directions() {
        let mut app = App::new();
        let order = app.settings_in_order();
        app.select_setting(order[0]);

        app.prev_setting();
        assert_eq!(app.selected_setting(), *order.last().unwrap());

        app.next_setting();
        assert_eq!(app.selected_setting(), order[0]);
    }

    #[test]
    fn every_reachable_index_has_a_label() {
        let mut app = App::new();
        for _ in 0..AppConfig::SETTING_COUNT * 2 {
            let (label, _, _) = app.config.describe_id(app.selected_setting());
            assert!(!label.is_empty());
            app.next_setting();
        }
    }

    /// A setting no page shows could not be reached, and one on two pages
    /// would be walked twice.
    #[test]
    fn every_setting_is_on_exactly_one_page() {
        let mut app = App::new();
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        let mut order: Vec<usize> = app
            .settings_in_order()
            .into_iter()
            .map(SettingId::index)
            .collect();
        order.sort_unstable();
        let all: Vec<usize> = SettingId::ALL.into_iter().map(SettingId::index).collect();
        assert_eq!(order, all);
        assert_eq!(App::new().settings_page(), SettingsPage::ALL[0]);

        // Without a receiver the switch for usage data is on no page, and
        // the arrow keys never reach it.
        app.usage_receiver = None;
        let order = app.settings_in_order();
        assert_eq!(order.len(), AppConfig::SETTING_COUNT - 1);
        assert!(!order.contains(&SettingId::ShareUsageData));
    }

    /// The arrow keys walk the settings as they are drawn, and the page on
    /// screen is the one the keyboard is on.
    #[test]
    fn the_page_follows_the_keyboard() {
        let mut app = App::new();
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        app.select_setting(SettingId::CreateVssBeforeRepair);
        let mut seen = vec![app.settings_page()];
        for _ in 1..AppConfig::SETTING_COUNT {
            app.next_setting();
            assert!(
                app.settings_page()
                    .settings()
                    .contains(&app.selected_setting())
            );
            if seen.last() != Some(&app.settings_page()) {
                seen.push(app.settings_page());
            }
        }
        // Every page with settings, each once, in the list's order.
        let with_settings: Vec<_> = SettingsPage::ALL
            .into_iter()
            .filter(|page| !page.settings().is_empty())
            .collect();
        assert_eq!(seen, with_settings);
    }

    /// The switch in Settings cannot be a yes nobody was told about: on
    /// goes through the question, by the mouse and by every key that
    /// changes a setting. Off is at once.
    #[test]
    fn switching_usage_data_on_in_settings_asks_the_question() {
        let mut app = App::new();
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        app.select_setting(SettingId::ShareUsageData);

        app.toggle_current_setting();
        assert!(app.usage_question);
        assert!(!app.config.share_usage_data);
        app.answer_usage_question(false);

        for increase in [true, false] {
            app.adjust_current_setting(increase);
            assert!(app.usage_question);
            assert!(!app.config.share_usage_data);
            app.answer_usage_question(false);
        }
        app.open_setting_input();
        assert!(app.usage_question);
        app.answer_usage_question(true);
        assert!(app.config.share_usage_data);

        app.toggle_current_setting();
        assert!(!app.config.share_usage_data, "off needs no question");
        assert!(!app.usage_question);
    }

    #[test]
    fn opening_a_page_takes_the_keyboard_along() {
        let mut app = App::new();
        app.select_setting(SettingId::AutoBackupRegistry);

        // The page it is on already: the selection stays.
        app.open_settings_page(SettingsPage::Repairs);
        assert_eq!(app.selected_setting(), SettingId::AutoBackupRegistry);

        app.open_settings_page(SettingsPage::Scans);
        assert_eq!(app.settings_page(), SettingsPage::Scans);
        assert_eq!(app.selected_setting(), SettingsPage::Scans.settings()[0]);

        app.open_settings_page(SettingsPage::Undo);
        assert_eq!(app.settings_page(), SettingsPage::Undo);
        assert!(app.backups_focused(), "the arrow keys walk the backups");

        app.open_settings_page(SettingsPage::General);
        assert!(!app.backups_focused());
        assert_eq!(app.settings_page(), SettingsPage::General);
    }

    #[test]
    fn the_pages_are_turned_in_the_order_of_the_list_and_around() {
        let mut app = App::new();
        app.select_setting(SettingId::CreateVssBeforeRepair);
        for page in SettingsPage::ALL.into_iter().cycle().skip(1).take(5) {
            app.next_settings_page();
            assert_eq!(app.settings_page(), page);
        }
        app.prev_settings_page();
        assert_eq!(app.settings_page(), *SettingsPage::ALL.last().unwrap());
    }

    #[test]
    fn open_setting_input_opens_dialog_for_numeric_settings() {
        let mut app = App::new();
        app.config.temp_clean_threshold_mb = 500;
        app.config.max_event_log_hours = 24;

        app.select_setting(SettingId::TempCleanThresholdMb);
        app.open_setting_input();

        assert!(app.setting_input.is_some());
        let input = app.setting_input.as_ref().unwrap();
        assert_eq!(input.setting_id, SettingId::TempCleanThresholdMb);
        assert_eq!(input.setting_name, "Temp file threshold");
        assert_eq!(input.buffer, "500");

        app.select_setting(SettingId::MaxEventLogHours);
        app.open_setting_input();
        let input5 = app.setting_input.as_ref().unwrap();
        assert_eq!(input5.setting_id, SettingId::MaxEventLogHours);
        assert_eq!(input5.setting_name, "Event log analysis window");
        assert_eq!(input5.buffer, "24");
    }

    /// A background scan Windows did not set up, such as one WinMedic refuses
    /// for a winmedic.exe in Downloads, does not stay switched on.
    #[test]
    fn a_background_scan_that_could_not_be_set_up_stays_off() {
        let mut app = App::new();
        app.config.helper_enabled = false;
        app.system_actions.sync_helper_task = |enabled, _| {
            if enabled {
                Err("PC\\Bob can change C:\\Users\\Bob\\Downloads\\winmedic.exe".to_string())
            } else {
                Ok(())
            }
        };
        app.select_setting(SettingId::HelperEnabled);

        app.toggle_current_setting();

        assert!(!app.config.helper_enabled);
        let message = app.status_message.unwrap_or_default();
        assert!(
            message.starts_with("The background scan stays off: "),
            "{message}"
        );
        assert!(message.contains("Downloads"), "{message}");
    }

    #[test]
    fn submit_setting_input_validates_and_updates_config() {
        let mut app = App::new();
        app.config.temp_clean_threshold_mb = 500;
        app.config.helper_frequency_hours = 24;
        app.select_setting(SettingId::TempCleanThresholdMb);
        app.open_setting_input();

        // Valid edit
        if let Some(input) = app.setting_input.as_mut() {
            input.buffer = "750".to_string();
        }
        assert!(app.submit_setting_input());
        assert!(app.setting_input.is_none());
        assert_eq!(app.config.temp_clean_threshold_mb, 750);

        // Invalid edit: empty
        app.select_setting(SettingId::TempCleanThresholdMb);
        app.open_setting_input();
        if let Some(input) = app.setting_input.as_mut() {
            input.buffer = "".to_string();
        }
        assert!(!app.submit_setting_input());
        assert!(app.setting_input.is_some());
        assert!(app.setting_input.as_ref().unwrap().error_msg.is_some());

        // Cancel dialog
        app.cancel_setting_input();
        assert!(app.setting_input.is_none());

        // Test helper frequency setting
        app.select_setting(SettingId::HelperFrequencyHours);
        app.open_setting_input();
        assert!(app.setting_input.is_some());
        let input8 = app.setting_input.as_ref().unwrap();
        assert_eq!(input8.setting_id, SettingId::HelperFrequencyHours);
        assert_eq!(input8.setting_name, "WinMedicHelper scan frequency");
        assert_eq!(input8.buffer, "24");

        // In range, but Task Scheduler has no way to repeat every 30 h.
        if let Some(input) = app.setting_input.as_mut() {
            input.buffer = "30".to_string();
        }
        assert!(!app.submit_setting_input());
        assert!(app.setting_input.as_ref().unwrap().error_msg.is_some());

        if let Some(input) = app.setting_input.as_mut() {
            input.buffer = "48".to_string();
        }
        assert!(app.submit_setting_input());
        assert_eq!(app.config.helper_frequency_hours, 48);
    }
}
