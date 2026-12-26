use super::state::{App, SafetyFocus, SettingInput};
use crate::config::{AppConfig, SettingId, ThemePreference};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPage {
    Repairs,
    Undo,
    Scans,
    Logs,
    General,
}

impl SettingsPage {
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

    pub fn summary(self) -> &'static str {
        match self {
            Self::Repairs => {
                "What WinMedic does before and while it repairs. Applies to all accounts on this PC."
            }
            Self::Undo => "Take back what a repair changed.",
            Self::Scans => "What a scan reports. Applies to all accounts on this PC.",
            Self::Logs => "What WinMedic did on this PC. Applies to all accounts on this PC.",
            Self::General => {
                "Appearance, updates, and removing WinMedic. Applies to all accounts on this PC."
            }
        }
    }

    pub fn settings(self) -> &'static [SettingId] {
        match self {
            Self::Repairs => &[
                SettingId::CreateVssBeforeRepair,
                SettingId::AutoBackupRegistry,
                SettingId::AutoRestartServices,
            ],
            Self::Undo => &[],
            Self::Scans => &[SettingId::TempCleanThresholdMb, SettingId::MaxEventLogHours],
            Self::Logs => &[SettingId::VerboseLogging],
            Self::General => &[
                SettingId::CheckForUpdates,
                SettingId::CheckForPrereleases,
                SettingId::ShareUsageData,
            ],
        }
    }

    pub fn of_setting(id: SettingId) -> Self {
        Self::ALL
            .into_iter()
            .find(|page| page.settings().contains(&id))
            .unwrap_or(Self::General)
    }
}

impl App {
    pub fn selected_setting(&self) -> SettingId {
        SettingId::from_index(self.selected_setting_index)
            .unwrap_or(SettingId::CreateVssBeforeRepair)
    }

    pub fn select_setting(&mut self, id: SettingId) {
        self.selected_setting_index = id.index();
    }

    pub fn settings_on(&self, page: SettingsPage) -> Vec<SettingId> {
        page.settings()
            .iter()
            .copied()
            .filter(|id| *id != SettingId::ShareUsageData || self.offers_usage_data())
            .collect()
    }

    fn settings_in_order(&self) -> Vec<SettingId> {
        SettingsPage::ALL
            .into_iter()
            .flat_map(|page| self.settings_on(page))
            .collect()
    }

    // Derived from focus/selection so Enter/Space never edits an off-screen setting.
    pub fn settings_page(&self) -> SettingsPage {
        if self.backups_focused() {
            SettingsPage::Undo
        } else {
            SettingsPage::of_setting(self.selected_setting())
        }
    }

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
            .position(|&p| p == self.settings_page())
            .unwrap_or(0);
        self.open_settings_page(pages[(at + by) % pages.len()]);
    }

    pub fn next_setting(&mut self) {
        self.step_setting(1);
    }

    pub fn prev_setting(&mut self) {
        self.step_setting(self.settings_in_order().len() - 1);
    }

    fn step_setting(&mut self, by: usize) {
        let order = self.settings_in_order();
        let current = self.selected_setting();
        let at = order.iter().position(|&id| id == current).unwrap_or(0);
        self.select_setting(order[(at + by) % order.len()]);
    }

    // Usage reporting turns on only after confirming the consent modal for this account.
    fn asks_before_sharing(&mut self) -> bool {
        let asks =
            self.selected_setting() == SettingId::ShareUsageData && !self.shares_usage_data();
        if asks && self.offers_usage_data() {
            self.open_usage_question();
        }
        asks
    }

    pub fn settings_summary(&self, page: SettingsPage) -> &'static str {
        if page == SettingsPage::General && self.offers_usage_data() {
            "Appearance and updates apply to all accounts on this PC; usage-data consent applies to this Windows account only."
        } else {
            page.summary()
        }
    }

    pub fn set_theme_preference(&mut self, preference: ThemePreference) {
        if self.config.theme == preference {
            return;
        }
        self.config.theme = preference;
        let label = preference.label();
        self.status_message = Some(match self.persist_config() {
            None => format!("Theme set to {label}."),
            Some(e) => format!("Theme set to {label}. The choice could not be saved: {e}"),
        });
    }

    pub fn toggle_current_setting(&mut self) {
        if self.asks_before_sharing() {
            return;
        }
        let id = self.selected_setting();
        let changed = if id == SettingId::ShareUsageData {
            self.set_share_usage_data(false)
        } else if id.is_numeric() {
            self.config.adjust_id(id, true)
        } else {
            self.config.toggle_id(id)
        };
        if changed {
            self.apply_config_change();
        }
    }

    pub fn adjust_current_setting(&mut self, increase: bool) {
        if self.asks_before_sharing() {
            return;
        }
        let id = self.selected_setting();
        let changed = if id == SettingId::ShareUsageData {
            self.set_share_usage_data(false)
        } else {
            self.config.adjust_id(id, increase)
        };
        if changed {
            self.apply_config_change();
        }
    }

    pub fn setting_input(&self) -> Option<&SettingInput> {
        self.modals.setting_input.as_ref()
    }

    pub fn set_setting_input_buffer(&mut self, value: impl Into<String>) {
        if let Some(input) = self.modals.setting_input.as_mut() {
            input.buffer = value.into();
            input.error_msg = None;
        }
    }

    pub fn open_setting_input(&mut self) {
        let id = self.selected_setting();
        let spec = match id {
            SettingId::TempCleanThresholdMb => (
                "Cleanup / temp size threshold",
                "MB",
                AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB,
                AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB,
                self.config.temp_clean_threshold_mb,
            ),
            SettingId::MaxEventLogHours => (
                "Event log analysis window",
                "hours",
                u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MIN),
                u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MAX),
                u64::from(self.config.max_event_log_hours),
            ),
            _ => return self.toggle_current_setting(),
        };
        self.modals.setting_input = Some(SettingInput {
            setting_id: id,
            setting_name: spec.0.to_string(),
            unit: spec.1.to_string(),
            min_value: spec.2,
            max_value: spec.3,
            buffer: spec.4.to_string(),
            error_msg: None,
        });
    }

    pub fn submit_setting_input(&mut self) -> bool {
        let Some(input) = self.modals.setting_input.as_mut() else {
            return false;
        };
        let trimmed = input.buffer.trim();
        let val = if trimmed.is_empty() {
            input.error_msg = Some("Value cannot be empty.".to_string());
            return false;
        } else if let Ok(v) = trimmed.parse::<u64>() {
            v
        } else {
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
        match input.setting_id {
            SettingId::TempCleanThresholdMb => self.config.temp_clean_threshold_mb = val,
            SettingId::MaxEventLogHours => self.config.max_event_log_hours = val as u32,
            _ => {}
        }
        self.modals.setting_input = None;
        self.apply_config_change();
        true
    }

    pub fn cancel_setting_input(&mut self) {
        self.modals.setting_input = None;
    }

    pub fn toggle_advanced_mode(&mut self) {
        self.config.advanced_mode = !self.config.advanced_mode;
        let mode = if self.config.advanced_mode {
            "Advanced mode: every finding with its details, the filters and the logs"
        } else {
            "Easy mode: only what needs doing"
        };
        self.status_message = Some(match self.persist_config() {
            None => format!("{mode}. F7 switches back."),
            Some(e) => format!("{mode}. The choice could not be saved: {e}"),
        });
    }

    fn apply_config_change(&mut self) {
        self.status_message = Some(if !self.host.persistence_enabled() {
            "Setting changed.".to_string()
        } else {
            match self.persist_config() {
                None => format!("Setting saved: {}", AppConfig::config_path().display()),
                Some(e) => format!("Setting could not be saved: {e}"),
            }
        });
        // Rebuild the engine after an active run ends so modules pick up changes.
        if self.is_busy() {
            self.settings_changed_while_busy = true;
            return;
        }
        self.rebuild_engine();
        let (progress, statuses) = Self::module_lists(&self.engine);
        self.scan.module_progress_list = progress;
        self.module_statuses = Self::reconcile_module_statuses(&statuses, &self.module_statuses);
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
