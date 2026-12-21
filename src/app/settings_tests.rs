use super::*;
use crate::modules::ModuleStatus;

#[test]
fn mode_theme_and_setting_toggles_preserve_navigation_and_scan_badges() {
    let mut app = App::new();
    app.config.advanced_mode = false;
    let tab = app.active_tab;

    app.toggle_advanced_mode();
    assert!(app.config.advanced_mode && app.status_message.is_some());
    app.toggle_advanced_mode();
    assert!(!app.config.advanced_mode && app.active_tab == tab);

    // Theme preference transitions and no-op when unchanged.
    assert_eq!(app.config.theme, ThemePreference::System);
    for theme in [
        ThemePreference::Dark,
        ThemePreference::Light,
        ThemePreference::System,
    ] {
        app.status_message = None;
        app.set_theme_preference(theme);
        assert_eq!(app.config.theme, theme);
        assert!(app.status_message.is_some());

        app.status_message = Some("sentinel".to_string());
        app.set_theme_preference(theme);
        assert_eq!(app.status_message.as_deref(), Some("sentinel"));
    }

    // Changing a setting after a scan preserves Passed/Failed module badges.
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

#[test]
fn settings_pages_and_keyboard_navigation_invariants() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);

    // Every SettingId appears on exactly one page when a receiver is configured.
    let mut order: Vec<usize> = app
        .settings_in_order()
        .into_iter()
        .map(SettingId::index)
        .collect();
    order.sort_unstable();
    let all: Vec<usize> = SettingId::ALL.into_iter().map(SettingId::index).collect();
    assert_eq!(order, all);
    assert_eq!(App::new().settings_page(), SettingsPage::ALL[0]);

    // Walking next_setting visits every non-empty page in order with non-empty labels and wraps.
    app.select_setting(SettingId::CreateVssBeforeRepair);
    let mut seen = vec![app.settings_page()];
    for _ in 1..AppConfig::SETTING_COUNT {
        app.next_setting();
        let (label, _, _) = app.config.describe_id(app.selected_setting());
        assert!(!label.is_empty());
        assert!(
            app.settings_page()
                .settings()
                .contains(&app.selected_setting())
        );
        if seen.last() != Some(&app.settings_page()) {
            seen.push(app.settings_page());
        }
    }
    let with_settings: Vec<_> = SettingsPage::ALL
        .into_iter()
        .filter(|page| !page.settings().is_empty())
        .collect();
    assert_eq!(seen, with_settings);

    let ordered = app.settings_in_order();
    app.select_setting(ordered[0]);
    app.prev_setting();
    assert_eq!(app.selected_setting(), *ordered.last().unwrap());
    app.next_setting();
    assert_eq!(app.selected_setting(), ordered[0]);

    // Without a receiver, ShareUsageData is omitted from reachable settings.
    app.usage.receiver = None;
    let without_usage = app.settings_in_order();
    assert_eq!(without_usage.len(), AppConfig::SETTING_COUNT - 1);
    assert!(!without_usage.contains(&SettingId::ShareUsageData));

    // Page navigation and opening a page synchronize keyboard selection & backup focus.
    app.select_setting(SettingId::AutoBackupRegistry);
    app.open_settings_page(SettingsPage::Repairs);
    assert_eq!(app.selected_setting(), SettingId::AutoBackupRegistry);
    app.open_settings_page(SettingsPage::Scans);
    assert_eq!(app.selected_setting(), SettingsPage::Scans.settings()[0]);
    app.open_settings_page(SettingsPage::Undo);
    assert!(app.backups_focused());
    app.open_settings_page(SettingsPage::General);
    assert!(!app.backups_focused());

    app.select_setting(SettingId::CreateVssBeforeRepair);
    for page in SettingsPage::ALL.into_iter().cycle().skip(1).take(5) {
        app.next_settings_page();
        assert_eq!(app.settings_page(), page);
    }
    app.prev_settings_page();
    assert_eq!(app.settings_page(), *SettingsPage::ALL.last().unwrap());
}

#[test]
fn enabling_usage_data_in_settings_always_opens_consent_modal() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.select_setting(SettingId::ShareUsageData);

    app.toggle_current_setting();
    assert!(app.usage.question && !app.config.share_usage_data);
    app.answer_usage_question(false);

    for increase in [true, false] {
        app.adjust_current_setting(increase);
        assert!(app.usage.question && !app.config.share_usage_data);
        app.answer_usage_question(false);
    }

    app.open_setting_input();
    assert!(app.usage.question);
    app.answer_usage_question(true);
    assert!(app.config.share_usage_data);

    // Switching off needs no confirmation modal.
    app.toggle_current_setting();
    assert!(!app.config.share_usage_data && !app.usage.question);
}

#[test]
fn numeric_setting_input_bounds_and_validation() {
    let mut app = App::new();
    app.config.temp_clean_threshold_mb = 500;
    app.config.max_event_log_hours = 24;
    app.config.helper_frequency_hours = 24;

    struct NumericCase<'a> {
        id: SettingId,
        initial_buf: &'a str,
        min_val: u64,
        max_val: u64,
        invalid: &'a [&'a str],
        valid: &'a [&'a str],
    }

    let cases = [
        NumericCase {
            id: SettingId::TempCleanThresholdMb,
            initial_buf: "500",
            min_val: AppConfig::TEMP_CLEAN_THRESHOLD_MIN_MB,
            max_val: AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB,
            invalid: &["", "0", "99", "100001", "1000000"],
            valid: &["100", "750", "100000"],
        },
        NumericCase {
            id: SettingId::MaxEventLogHours,
            initial_buf: "24",
            min_val: u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MIN),
            max_val: u64::from(AppConfig::MAX_EVENT_LOG_HOURS_MAX),
            invalid: &["", "0", "721", "8760"],
            valid: &["1", "720"],
        },
        NumericCase {
            id: SettingId::HelperFrequencyHours,
            initial_buf: "24",
            min_val: u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MIN),
            max_val: u64::from(AppConfig::HELPER_FREQUENCY_HOURS_MAX),
            invalid: &["", "0", "30", "721"],
            valid: &["48"],
        },
    ];

    for case in cases {
        let NumericCase {
            id,
            initial_buf,
            min_val,
            max_val,
            invalid,
            valid,
        } = case;
        app.select_setting(id);
        app.open_setting_input();
        let input = app.overlays.setting_input.as_ref().expect("input modal");
        assert_eq!(input.setting_id, id);
        assert_eq!(input.buffer, initial_buf);
        assert_eq!((input.min_value, input.max_value), (min_val, max_val));

        for bad in invalid {
            app.overlays.setting_input.as_mut().unwrap().buffer = (*bad).to_string();
            assert!(!app.submit_setting_input(), "{id:?} must reject {bad:?}");
            assert!(
                app.overlays
                    .setting_input
                    .as_ref()
                    .unwrap()
                    .error_msg
                    .is_some()
            );
        }
        app.cancel_setting_input();
        assert!(app.overlays.setting_input.is_none());

        for good in valid {
            app.open_setting_input();
            app.overlays.setting_input.as_mut().unwrap().buffer = (*good).to_string();
            assert!(app.submit_setting_input(), "{id:?} must accept {good:?}");
            assert!(app.overlays.setting_input.is_none());
        }
    }

    assert_eq!(
        app.config.temp_clean_threshold_mb,
        AppConfig::TEMP_CLEAN_THRESHOLD_MAX_MB
    );
    assert_eq!(
        app.config.max_event_log_hours,
        AppConfig::MAX_EVENT_LOG_HOURS_MAX
    );
    assert_eq!(app.config.helper_frequency_hours, 48);
}

#[test]
fn helper_sync_failure_stays_off_and_stale_failure_is_ignored() {
    // Synchronous fallback path (no tokio runtime): failed setup rolls back helper_enabled.
    let mut app = App::new();
    app.config.helper_enabled = false;
    app.system_actions.sync_helper_task = |enabled, _| {
        if enabled {
            Err(r"PC\Bob can change C:\Users\Bob\Downloads\winmedic.exe".to_string())
        } else {
            Ok(())
        }
    };
    app.select_setting(SettingId::HelperEnabled);
    app.toggle_current_setting();
    assert!(!app.config.helper_enabled);
    assert!(
        app.status_message
            .as_deref()
            .is_some_and(|m| m.contains("Downloads"))
    );

    // Out-of-order stale failure (seq < current) must not revert newer state.
    app.config.helper_enabled = true;
    app.helper_sync.seq = 3;
    app.finish_helper_task_sync(
        1,
        SettingId::HelperEnabled,
        true,
        "enabled".to_string(),
        Err("schtasks collision".to_string()),
    );
    assert!(app.config.helper_enabled);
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
            .is_some_and(|m| m.contains("schtasks access denied"))
    );
}

#[tokio::test]
async fn manual_update_check_runs_when_auto_updates_off_and_respects_prereleases() {
    use crate::app::ManualUpdateStatus;
    use crate::utils::updater::{UpdateCheckOutcome, UpdateInfo};
    use std::sync::atomic::{AtomicBool, Ordering};

    static SAW_PRERELEASE_FLAG: AtomicBool = AtomicBool::new(false);

    let mut app = App::new();
    app.config.check_for_updates = false;
    app.config.check_for_prereleases = true;
    app.system_actions.check_for_update = |include_prereleases| {
        SAW_PRERELEASE_FLAG.store(include_prereleases, Ordering::SeqCst);
        Box::pin(async move {
            if include_prereleases {
                UpdateCheckOutcome::UpdateAvailable(UpdateInfo {
                    current_version: "1.1.0".into(),
                    latest_version: "v1.2.0-pre.1".into(),
                    release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v1.2.0-pre.1"
                        .into(),
                    release_name: None,
                    release_body: None,
                    download: None,
                })
            } else {
                UpdateCheckOutcome::UpToDate
            }
        })
    };

    app.check_for_updates_now();
    assert_eq!(app.update.manual_status, ManualUpdateStatus::Checking);
    for _ in 0..50 {
        app.process_background_events();
        if app.update.manual_status != ManualUpdateStatus::Checking {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(SAW_PRERELEASE_FLAG.load(Ordering::SeqCst));
    assert_eq!(
        app.update.manual_status,
        ManualUpdateStatus::UpdateAvailable
    );
    assert_eq!(
        app.available_update
            .as_ref()
            .map(|u| u.latest_version.as_str()),
        Some("v1.2.0-pre.1")
    );

    // Turning pre-releases off while auto-updates stay off re-checks stable only
    // and clears the pre-release update banner once UpToDate arrives.
    app.config.check_for_prereleases = false;
    app.check_for_updates_now();
    for _ in 0..50 {
        app.process_background_events();
        if app.update.manual_status != ManualUpdateStatus::Checking {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(!SAW_PRERELEASE_FLAG.load(Ordering::SeqCst));
    assert_eq!(app.update.manual_status, ManualUpdateStatus::UpToDate);
    assert!(app.available_update.is_none());

    // Network/parse failure surfaces Failed status cleanly.
    app.system_actions.check_for_update = |_| Box::pin(async { UpdateCheckOutcome::Failed });
    app.check_for_updates_now();
    for _ in 0..50 {
        app.process_background_events();
        if app.update.manual_status != ManualUpdateStatus::Checking {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(app.update.manual_status, ManualUpdateStatus::Failed);
}
