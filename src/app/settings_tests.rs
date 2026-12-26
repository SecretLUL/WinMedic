use super::*;
use crate::modules::ModuleStatus;
use std::time::Duration;

#[test]
fn mode_theme_and_settings_preserve_badges() {
    let mut app = App::new();
    app.config.advanced_mode = false;
    app.toggle_advanced_mode();
    assert!(app.config.advanced_mode);
    app.set_theme_preference(ThemePreference::Dark);
    app.status_message = Some("keep".into());
    app.set_theme_preference(ThemePreference::Dark);
    assert_eq!(app.status_message.as_deref(), Some("keep"));

    app.scan.last_timestamp = Some("2026-10-10 12:00:00".into());
    app.module_statuses[0].3 = ModuleStatus::Passed;
    app.module_statuses[1].3 = ModuleStatus::Failed("denied".into());
    app.select_setting(SettingId::VerboseLogging);
    app.toggle_current_setting();
    assert_eq!(app.module_statuses[0].3, ModuleStatus::Passed);
    assert_eq!(
        app.module_statuses[1].3,
        ModuleStatus::Failed("denied".into())
    );
}

#[test]
fn settings_pages_cover_all_ids_and_respect_usage_receiver() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    let mut order: Vec<usize> = app
        .settings_in_order()
        .into_iter()
        .map(SettingId::index)
        .collect();
    order.sort_unstable();
    assert_eq!(
        order,
        SettingId::ALL
            .into_iter()
            .map(SettingId::index)
            .collect::<Vec<_>>()
    );

    app.usage.receiver = None;
    assert!(!app.settings_in_order().contains(&SettingId::ShareUsageData));

    app.open_settings_page(SettingsPage::Undo);
    assert!(app.backups_focused() && app.settings_page() == SettingsPage::Undo);
    app.open_settings_page(SettingsPage::General);
    assert!(!app.backups_focused() && app.settings_page() == SettingsPage::General);
}

#[test]
fn enabling_usage_data_always_requires_consent_modal() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.select_setting(SettingId::ShareUsageData);
    for trigger in [
        |a: &mut App| a.toggle_current_setting(),
        |a: &mut App| a.adjust_current_setting(true),
        |a: &mut App| a.adjust_current_setting(false),
        |a: &mut App| a.open_setting_input(),
    ] {
        trigger(&mut app);
        assert!(app.usage_consent().is_some() && !app.config.share_usage_data);
        app.answer_usage_question(false);
    }
    app.toggle_current_setting();
    app.answer_usage_question(true);
    assert!(app.config.share_usage_data);
    app.toggle_current_setting();
    assert!(!app.config.share_usage_data && app.usage_consent().is_none());
}

#[test]
fn numeric_setting_input_bounds_validation() {
    let mut app = App::new();
    for (id, bad, good) in [
        (
            SettingId::TempCleanThresholdMb,
            &["", "0", "99", "100001"][..],
            &["100", "100000"][..],
        ),
        (
            SettingId::MaxEventLogHours,
            &["", "0", "721"][..],
            &["1", "720"][..],
        ),
    ] {
        app.select_setting(id);
        for b in bad {
            app.open_setting_input();
            app.set_setting_input_buffer(*b);
            assert!(
                !app.submit_setting_input() && app.setting_input().unwrap().error_msg.is_some()
            );
        }
        app.cancel_setting_input();
        for g in good {
            app.open_setting_input();
            app.set_setting_input_buffer(*g);
            assert!(app.submit_setting_input() && app.setting_input().is_none());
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
}

#[tokio::test]
async fn manual_update_check_runs_when_auto_off_and_respects_prereleases() {
    use crate::app::{ManualUpdateStatus, host::RecordingHost};
    use crate::utils::updater::{UpdateCheckOutcome, UpdateInfo};

    async fn poll(app: &mut App) {
        app.check_for_updates_now();
        for _ in 0..50 {
            app.process_background_events();
            if app.update.manual_status != ManualUpdateStatus::Checking {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("update check timed out");
    }

    let host = RecordingHost::shared();
    host.set_update_check_handler(|pre| {
        if pre {
            UpdateCheckOutcome::UpdateAvailable(UpdateInfo {
                current_version: "1.1.0".into(),
                latest_version: "v1.2.0-pre.1".into(),
                release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v1.2.0-pre.1"
                    .into(),
                release_name: None,
                release_body: None,
            })
        } else {
            UpdateCheckOutcome::UpToDate
        }
    });
    let mut app = App::with_host(host.clone());
    app.config.check_for_updates = false;
    app.config.check_for_prereleases = true;
    poll(&mut app).await;
    assert_eq!(
        app.update.manual_status,
        ManualUpdateStatus::UpdateAvailable
    );

    app.config.check_for_prereleases = false;
    poll(&mut app).await;
    assert_eq!(
        (host.update_check_calls(), app.update.manual_status),
        (vec![true, false], ManualUpdateStatus::UpToDate)
    );
    assert!(app.available_update.is_none());

    host.set_update_check_handler(|_| UpdateCheckOutcome::Failed);
    poll(&mut app).await;
    assert_eq!(app.update.manual_status, ManualUpdateStatus::Failed);
}
