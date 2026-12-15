use super::BackgroundEvent;
use super::state::{App, SafetyFocus, SettingInput};
use crate::config::{AppConfig, SettingId, ThemePreference};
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
            Self::General => "Appearance, updates, and removing WinMedic.",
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
            Self::General => &[
                SettingId::CheckForUpdates,
                SettingId::CheckForPrereleases,
                SettingId::ShareUsageData,
            ],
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
            SettingId::CheckForUpdates
            | SettingId::CheckForPrereleases
            | SettingId::ShareUsageData => Self::General,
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
                self.safety.focus = SafetyFocus::Settings;
                self.select_setting(first);
            }
            None => self.safety.focus = SafetyFocus::Backups,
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

    /// Usage data is switched on by confirming the consent modal and by nothing
    /// else, so that whoever agrees has read where it goes. Switching it on
    /// here opens that modal; switching it off needs no modal.
    fn asks_before_sharing(&mut self) -> bool {
        let asks =
            self.selected_setting() == SettingId::ShareUsageData && !self.config.share_usage_data;
        if asks && self.offers_usage_data() {
            self.open_usage_question();
        }
        asks
    }

    /// One line under a page's title: what the page is for.
    pub fn settings_summary(&self, page: SettingsPage) -> &'static str {
        if page == SettingsPage::General && self.offers_usage_data() {
            "Appearance, updates, usage data, and removing WinMedic."
        } else {
            page.summary()
        }
    }

    /// Change the color theme preference (`System`, `Light`, `Dark`) and
    /// persist it when config persistence is enabled.
    pub fn set_theme_preference(&mut self, preference: ThemePreference) {
        if self.config.theme == preference {
            return;
        }
        self.config.theme = preference;
        let label = preference.label();
        let unsaved = if self.system_actions.persist_config {
            self.config.save().err()
        } else {
            None
        };
        self.status_message = Some(match unsaved {
            None => format!("Theme set to {label}."),
            Some(e) => format!("Theme set to {label}. The choice could not be saved: {e}"),
        });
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
                self.overlays.setting_input = Some(SettingInput {
                    setting_id: SettingId::TempCleanThresholdMb,
                    setting_name: "Cleanup / temp size threshold".to_string(),
                    unit: "MB".to_string(),
                    min_value: AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB,
                    max_value: AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB,
                    buffer: self.config.temp_clean_threshold_mb.to_string(),
                    error_msg: None,
                });
            }
            SettingId::MaxEventLogHours => {
                self.overlays.setting_input = Some(SettingInput {
                    setting_id: SettingId::MaxEventLogHours,
                    setting_name: "Event log analysis window".to_string(),
                    unit: "Hours (h)".to_string(),
                    min_value: u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MIN),
                    max_value: u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MAX),
                    buffer: self.config.max_event_log_hours.to_string(),
                    error_msg: None,
                });
            }
            SettingId::HelperFrequencyHours => {
                self.overlays.setting_input = Some(SettingInput {
                    setting_id: SettingId::HelperFrequencyHours,
                    setting_name: "WinMedicHelper scan frequency".to_string(),
                    unit: "Hours (h)".to_string(),
                    min_value: u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MIN),
                    max_value: u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MAX),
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
        let Some(input) = self.overlays.setting_input.as_mut() else {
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

        self.overlays.setting_input = None;
        self.apply_config_change(id);
        true
    }

    /// Close the active setting input modal without applying changes.
    pub fn cancel_setting_input(&mut self) {
        self.overlays.setting_input = None;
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
            self.enqueue_helper_task_sync(id, enabled, frequency_hours, message);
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
        self.scan.module_progress_list = progress;
        // Preserve per-module scan badges (`Passed`, `Failed`, etc.) across
        // setting changes even after a clean scan where `issues.is_empty()`.
        self.module_statuses = Self::reconcile_module_statuses(&statuses, &self.module_statuses);
    }

    fn enqueue_helper_task_sync(
        &mut self,
        id: SettingId,
        enabled: bool,
        frequency_hours: u32,
        message: String,
    ) {
        self.helper_sync.seq = self.helper_sync.seq.wrapping_add(1);
        let seq = self.helper_sync.seq;
        let sync = self.system_actions.sync_helper_task;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            self.status_message = Some(message.clone());
            if self.helper_sync.in_flight {
                // Serialize `schtasks.exe`: record only the latest desired
                // state to run immediately once the active sync finishes.
                self.helper_sync.pending = Some((id, enabled, frequency_hours, message));
                return;
            }
            self.helper_sync.in_flight = true;
            let tx = self.bg_tx.clone();
            handle.spawn(async move {
                let blocking = tokio::task::spawn_blocking(move || sync(enabled, frequency_hours));
                let result = match tokio::time::timeout(Duration::from_secs(30), blocking).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(_)) => Err("background scan task sync stopped unexpectedly".to_string()),
                    Err(_) => Err("background scan task sync timed out".to_string()),
                };
                let _ = tx.send(BackgroundEvent::HelperTaskSynced {
                    seq,
                    setting_id: id,
                    requested_enabled: enabled,
                    base_message: message,
                    result,
                });
            });
        } else {
            let result = sync(enabled, frequency_hours);
            self.finish_helper_task_sync(seq, id, enabled, message, result);
        }
    }

    pub(super) fn finish_helper_task_sync(
        &mut self,
        seq: u64,
        id: SettingId,
        requested_enabled: bool,
        mut message: String,
        synced: Result<(), String>,
    ) {
        self.helper_sync.in_flight = false;
        if let Some((next_id, next_enabled, next_freq, next_msg)) = self.helper_sync.pending.take()
        {
            // A newer toggle superseded this sync: start converging Windows
            // to the latest desired state and ignore the stale result.
            self.enqueue_helper_task_sync(next_id, next_enabled, next_freq, next_msg);
            return;
        }
        if seq != self.helper_sync.seq {
            return;
        }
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
#[path = "settings_tests.rs"]
mod tests;
