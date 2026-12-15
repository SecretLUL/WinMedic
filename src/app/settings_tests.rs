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
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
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
    app.usage.receiver = None;
    let order = app.settings_in_order();
    assert_eq!(order.len(), AppConfig::SETTING_COUNT - 1);
    assert!(!order.contains(&SettingId::ShareUsageData));
}

/// The arrow keys walk the settings as they are drawn, and the page on
/// screen is the one the keyboard is on.
#[test]
fn the_page_follows_the_keyboard() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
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
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.select_setting(SettingId::ShareUsageData);

    app.toggle_current_setting();
    assert!(app.usage.question);
    assert!(!app.config.share_usage_data);
    app.answer_usage_question(false);

    for increase in [true, false] {
        app.adjust_current_setting(increase);
        assert!(app.usage.question);
        assert!(!app.config.share_usage_data);
        app.answer_usage_question(false);
    }
    app.open_setting_input();
    assert!(app.usage.question);
    app.answer_usage_question(true);
    assert!(app.config.share_usage_data);

    app.toggle_current_setting();
    assert!(!app.config.share_usage_data, "off needs no question");
    assert!(!app.usage.question);
}

#[test]
fn set_theme_preference_updates_config_and_status() {
    let mut app = App::new();
    assert_eq!(app.config.theme, ThemePreference::System);

    app.set_theme_preference(ThemePreference::Dark);
    assert_eq!(app.config.theme, ThemePreference::Dark);
    assert_eq!(app.status_message.as_deref(), Some("Theme set to Dark."));

    app.set_theme_preference(ThemePreference::Light);
    assert_eq!(app.config.theme, ThemePreference::Light);
    assert_eq!(app.status_message.as_deref(), Some("Theme set to Light."));

    // Setting the same preference again is a no-op.
    app.status_message = Some("Unchanged".to_string());
    app.set_theme_preference(ThemePreference::Light);
    assert_eq!(app.status_message.as_deref(), Some("Unchanged"));

    app.set_theme_preference(ThemePreference::System);
    assert_eq!(app.config.theme, ThemePreference::System);
    assert_eq!(app.status_message.as_deref(), Some("Theme set to System."));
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

    assert!(app.overlays.setting_input.is_some());
    let input = app.overlays.setting_input.as_ref().unwrap();
    assert_eq!(input.setting_id, SettingId::TempCleanThresholdMb);
    assert_eq!(input.setting_name, "Cleanup / temp size threshold");
    assert_eq!(input.buffer, "500");

    app.select_setting(SettingId::MaxEventLogHours);
    app.open_setting_input();
    let input5 = app.overlays.setting_input.as_ref().unwrap();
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
    if let Some(input) = app.overlays.setting_input.as_mut() {
        input.buffer = "750".to_string();
    }
    assert!(app.submit_setting_input());
    assert!(app.overlays.setting_input.is_none());
    assert_eq!(app.config.temp_clean_threshold_mb, 750);

    // Invalid edit: empty
    app.select_setting(SettingId::TempCleanThresholdMb);
    app.open_setting_input();
    if let Some(input) = app.overlays.setting_input.as_mut() {
        input.buffer = "".to_string();
    }
    assert!(!app.submit_setting_input());
    assert!(app.overlays.setting_input.is_some());
    assert!(
        app.overlays
            .setting_input
            .as_ref()
            .unwrap()
            .error_msg
            .is_some()
    );

    // Cancel dialog
    app.cancel_setting_input();
    assert!(app.overlays.setting_input.is_none());

    // Test helper frequency setting
    app.select_setting(SettingId::HelperFrequencyHours);
    app.open_setting_input();
    assert!(app.overlays.setting_input.is_some());
    let input8 = app.overlays.setting_input.as_ref().unwrap();
    assert_eq!(input8.setting_id, SettingId::HelperFrequencyHours);
    assert_eq!(input8.setting_name, "WinMedicHelper scan frequency");
    assert_eq!(input8.buffer, "24");

    // In range, but Task Scheduler has no way to repeat every 30 h.
    if let Some(input) = app.overlays.setting_input.as_mut() {
        input.buffer = "30".to_string();
    }
    assert!(!app.submit_setting_input());
    assert!(
        app.overlays
            .setting_input
            .as_ref()
            .unwrap()
            .error_msg
            .is_some()
    );

    if let Some(input) = app.overlays.setting_input.as_mut() {
        input.buffer = "48".to_string();
    }
    assert!(app.submit_setting_input());
    assert_eq!(app.config.helper_frequency_hours, 48);
}

#[test]
fn changing_a_setting_after_a_clean_scan_preserves_passed_and_failed_badges() {
    use crate::modules::ModuleStatus;

    let mut app = App::new();
    app.issues.clear();
    app.scan.last_timestamp = Some("2026-10-10 12:00:00".to_string());
    app.module_statuses[0].3 = ModuleStatus::Passed;
    app.module_statuses[1].3 = ModuleStatus::Failed("access denied".to_string());

    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();

    assert_eq!(app.module_statuses[0].3, ModuleStatus::Passed);
    assert_eq!(
        app.module_statuses[1].3,
        ModuleStatus::Failed("access denied".to_string())
    );
}

#[tokio::test]
async fn toggling_helper_setting_under_runtime_syncs_in_background() {
    let mut app = App::new();
    app.config.helper_enabled = false;
    app.system_actions.sync_helper_task = |enabled, _| {
        if enabled {
            Err("schtasks access denied".to_string())
        } else {
            Ok(())
        }
    };
    app.select_setting(SettingId::HelperEnabled);
    app.toggle_current_setting();

    // Wait for background sync completion event to roll back helper_enabled.
    for _ in 0..50 {
        app.process_background_events();
        if !app.config.helper_enabled {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(!app.config.helper_enabled);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("The background scan stays off")),
        "{:?}",
        app.status_message
    );
}

#[test]
fn stale_helper_sync_failure_does_not_revert_newer_enabled_setting() {
    let mut app = App::new();
    app.config.helper_enabled = true;
    app.helper_sync.seq = 3;

    // A stale failure from seq=1 must be ignored and must not revert helper_enabled.
    app.finish_helper_task_sync(
        1,
        SettingId::HelperEnabled,
        true,
        "Background scan enabled".to_string(),
        Err("schtasks collision".to_string()),
    );
    assert!(
        app.config.helper_enabled,
        "stale HelperTaskSynced failure must not revert helper_enabled"
    );
}

#[test]
fn selection_is_locked_during_active_scan() {
    let mut app = App::new();
    let mut issue = crate::engine::issue::Issue::new(
        "high_risk_fix",
        "tweaks",
        "High risk",
        "Tweaks",
        crate::engine::issue::Severity::Warning,
        crate::engine::issue::RiskScore::High,
        "desc",
        "details",
        "rec",
        vec!["step".to_string()],
    );
    issue.is_selected = false;
    app.issues.push(issue);
    app.scan.is_scanning = true;

    assert!(app.selection_locked());
    app.select_all_issues();
    app.toggle_selected_issue();
    assert!(
        !app.issues[0].is_selected,
        "selection shortcuts must be no-ops while a scan is running"
    );
}

#[test]
fn first_start_modal_defers_crash_check_until_confirmed() {
    let mut app = App::opening(
        AppConfig::default(),
        crate::config::ConfigStatus::Missing,
        None,
        false,
    );
    assert!(app.usage.question && app.usage.is_first_start);

    app.start_crash_check();
    assert!(
        app.overlays.deferred_crash_check,
        "start_crash_check must defer while the first-start modal is open"
    );

    app.confirm_usage_question();
    assert!(
        !app.overlays.deferred_crash_check,
        "confirming first-start must consume deferred_crash_check"
    );
}

#[test]
fn setting_input_bounds_match_app_config_clamps() {
    let mut app = App::new();

    // 1. TempCleanThresholdMb: 100..=100_000 MB
    app.select_setting(SettingId::TempCleanThresholdMb);
    app.open_setting_input();
    let input = app.overlays.setting_input.as_ref().unwrap();
    assert_eq!(input.min_value, AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB);
    assert_eq!(input.max_value, AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB);

    for invalid in ["0", "99", "100001", "1000000"] {
        app.overlays.setting_input.as_mut().unwrap().buffer = invalid.to_string();
        assert!(
            !app.submit_setting_input(),
            "TempCleanThresholdMb must reject out-of-clamp value {invalid}"
        );
    }
    app.overlays.setting_input.as_mut().unwrap().buffer =
        AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB.to_string();
    assert!(app.submit_setting_input());
    assert_eq!(
        app.config.temp_clean_threshold_mb,
        AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB
    );

    app.open_setting_input();
    app.overlays.setting_input.as_mut().unwrap().buffer =
        AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB.to_string();
    assert!(app.submit_setting_input());
    assert_eq!(
        app.config.temp_clean_threshold_mb,
        AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB
    );

    // 2. MaxEventLogHours: 1..=720 h
    app.select_setting(SettingId::MaxEventLogHours);
    app.open_setting_input();
    let input = app.overlays.setting_input.as_ref().unwrap();
    assert_eq!(
        input.min_value,
        u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MIN)
    );
    assert_eq!(
        input.max_value,
        u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MAX)
    );

    for invalid in ["0", "721", "8760"] {
        app.overlays.setting_input.as_mut().unwrap().buffer = invalid.to_string();
        assert!(
            !app.submit_setting_input(),
            "MaxEventLogHours must reject out-of-clamp value {invalid}"
        );
    }
    app.overlays.setting_input.as_mut().unwrap().buffer =
        AppConfig::MAX_EVENT_LOG_HOURS_MAX.to_string();
    assert!(app.submit_setting_input());
    assert_eq!(
        app.config.max_event_log_hours,
        AppConfig::MAX_EVENT_LOG_HOURS_MAX
    );

    // 3. HelperFrequencyHours: 1..=720 h
    app.select_setting(SettingId::HelperFrequencyHours);
    app.open_setting_input();
    let input = app.overlays.setting_input.as_ref().unwrap();
    assert_eq!(
        input.min_value,
        u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MIN)
    );
    assert_eq!(
        input.max_value,
        u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MAX)
    );
}
