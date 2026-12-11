use super::*;
use crate::app::{ConfirmRequest, TAB_COUNT};
use crate::config::SettingId;
use crate::engine::issue::{Issue, RiskScore};
use crate::safety::reg_backup::BackupRecord;

fn backup(id: &str) -> BackupRecord {
    BackupRecord {
        id: id.to_string(),
        timestamp: "2026-01-01 12:00:00".to_string(),
        description: format!("backup {}", id),
        key_path: format!("HKCU\\Test\\{}", id),
        file_path: format!("C:\\backups\\{}.reg", id),
    }
}

/// An `App` in Advanced mode, set rather than read from the developer's
/// own config, because Easy mode leaves most of the bindings below inert.
fn app() -> App {
    let mut app = App::new();
    app.issues.clear();
    app.config.advanced_mode = true;
    app
}

fn app_with_issues() -> App {
    let mut app = app();
    app.issues = vec![
        Issue::new(
            "a",
            "network",
            "DNS cache full",
            "Network",
            Severity::Critical,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        ),
        Issue::new(
            "b",
            "storage",
            "Temp bloat",
            "Storage",
            Severity::Warning,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        ),
    ];
    app
}

#[test]
fn a_pending_confirmation_swallows_every_other_key() {
    let mut app = app();
    app.pending_confirm = Some(ConfirmRequest::Remove);

    // 'q' or other arbitrary keys would normally trigger actions, but must be swallowed without dismissing.
    handle_key(&mut app, Key::Char('q'));
    assert!(!app.should_quit, "the modal must absorb the keystroke");
    assert!(
        app.pending_confirm.is_some(),
        "unrelated keys must not dismiss the modal"
    );

    // 'n' or Esc dismisses the confirmation.
    handle_key(&mut app, Key::Esc);
    assert!(app.pending_confirm.is_none(), "Esc dismisses the modal");
}

#[test]
fn confirm_modal_keys_test() {
    let mut app = app();

    // Dismiss via 'n'
    app.pending_confirm = Some(ConfirmRequest::Remove);
    handle_key(&mut app, Key::Char(' '));
    assert!(app.pending_confirm.is_some(), "Space ignored");
    handle_key(&mut app, Key::Char('n'));
    assert!(app.pending_confirm.is_none(), "'n' dismisses");

    // Dismiss via 'N'
    app.pending_confirm = Some(ConfirmRequest::Remove);
    handle_key(&mut app, Key::Char('N'));
    assert!(app.pending_confirm.is_none(), "'N' dismisses");

    // Confirm via 'y'
    app.pending_confirm = Some(ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "0.2.0".into(),
        release_url: "https://example.com".into(),
        download: None,
    });
    handle_key(&mut app, Key::Char('y'));
    assert!(app.pending_confirm.is_none(), "'y' confirms");

    // Confirm via 'Enter'
    app.pending_confirm = Some(ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "0.2.0".into(),
        release_url: "https://example.com".into(),
        download: None,
    });
    handle_key(&mut app, Key::Enter);
    handle_key(&mut app, Key::Char('j'));
    assert!(
        app.pending_confirm.is_some(),
        "Enter and 'j' move through lists; they answer no dialog"
    );
}

#[test]
fn help_overlay_only_responds_to_its_own_keys() {
    let mut app = app();
    app.overlays.show_help = true;
    app.active_tab = TAB_HOME;

    handle_key(&mut app, Key::Char('2'));
    assert!(app.overlays.show_help, "still open");
    assert_eq!(app.active_tab, TAB_HOME, "tab switch was swallowed");

    handle_key(&mut app, Key::Esc);
    assert!(!app.overlays.show_help);
}

/// `/` asks for the search box; it does not start capturing text itself.
#[test]
fn a_and_n_change_the_ticks_only_where_the_ticks_are_drawn() {
    let mut app = app_with_issues();
    app.issues[0].is_selected = false;
    let ticks = |app: &App| -> Vec<bool> { app.issues.iter().map(|i| i.is_selected).collect() };
    let before = ticks(&app);

    app.active_tab = TAB_SETTINGS;
    handle_key(&mut app, Key::Char('a'));
    assert_eq!(ticks(&app), before, "a on Settings");
    handle_key(&mut app, Key::Char('n'));
    assert_eq!(ticks(&app), before, "n on Settings");

    app.active_tab = TAB_HOME;
    handle_key(&mut app, Key::Char('a'));
    assert!(ticks(&app).iter().all(|ticked| *ticked));
    handle_key(&mut app, Key::Char('n'));
    assert!(ticks(&app).iter().all(|ticked| !*ticked));
}

#[test]
fn slash_requests_the_search_box_only_on_the_findings_view() {
    let mut app = app_with_issues();

    app.active_tab = TAB_SETTINGS;
    handle_key(&mut app, Key::Char('/'));
    assert!(
        !app.overlays.focus_search,
        "nothing to focus on the settings view"
    );

    app.active_tab = TAB_HOME;
    handle_key(&mut app, Key::Char('/'));
    assert!(app.overlays.focus_search);
    assert_eq!(app.search_query, "", "and types nothing by itself");
}

#[test]
fn tab_navigation_wraps_in_both_directions() {
    let mut app = app();
    app.active_tab = TAB_COUNT - 1;

    handle_key(&mut app, Key::Tab);
    assert_eq!(app.active_tab, 0);

    handle_key(&mut app, Key::BackTab);
    assert_eq!(app.active_tab, TAB_COUNT - 1);
}

#[test]
fn arrow_keys_and_hl_navigate_tabs_bios_style() {
    let mut app = app();
    app.active_tab = 0;

    // Right arrow advances tab
    handle_key(&mut app, Key::Right);
    assert_eq!(app.active_tab, 1);

    // 'h' goes back
    handle_key(&mut app, Key::Char('h'));
    assert_eq!(app.active_tab, 0);

    // 'l' advances tab
    handle_key(&mut app, Key::Char('l'));
    assert_eq!(app.active_tab, 1);

    // Left arrow goes back
    handle_key(&mut app, Key::Left);
    assert_eq!(app.active_tab, 0);

    // Left arrow wraps to last tab
    handle_key(&mut app, Key::Left);
    assert_eq!(app.active_tab, TAB_COUNT - 1);

    // Right arrow wraps back to first tab
    handle_key(&mut app, Key::Right);
    assert_eq!(app.active_tab, 0);
}

#[test]
fn plus_and_minus_adjust_settings_on_settings_tab() {
    let mut app = app();
    app.active_tab = TAB_SETTINGS;
    app.select_setting(SettingId::TempCleanThresholdMb);
    let initial = app.config.temp_clean_threshold_mb;

    handle_key(&mut app, Key::Char('+'));
    assert_eq!(app.config.temp_clean_threshold_mb, initial + 100);

    handle_key(&mut app, Key::Char('-'));
    assert_eq!(app.config.temp_clean_threshold_mb, initial);

    handle_key(&mut app, Key::Char(']'));
    assert_eq!(app.config.temp_clean_threshold_mb, initial + 100);

    handle_key(&mut app, Key::Char('['));
    assert_eq!(app.config.temp_clean_threshold_mb, initial);
}

#[test]
fn severity_filter_keys_only_apply_on_the_findings_view() {
    let mut app = app_with_issues();

    app.active_tab = TAB_SETTINGS;
    handle_key(&mut app, Key::Char('c'));
    assert_eq!(
        app.severity_filter, None,
        "no filtering on the settings view"
    );

    app.active_tab = TAB_HOME;
    handle_key(&mut app, Key::Char('c'));
    assert_eq!(app.severity_filter, Some(Severity::Critical));

    // Pressing it again clears it.
    handle_key(&mut app, Key::Char('c'));
    assert_eq!(app.severity_filter, None);
}

#[test]
fn escape_clears_filters_before_it_navigates_away() {
    let mut app = app_with_issues();
    app.active_tab = TAB_HOME;
    app.toggle_severity_filter(Severity::Critical);

    handle_key(&mut app, Key::Esc);
    assert!(!app.has_active_filters(), "first Esc clears the filter");
    assert_eq!(app.active_tab, TAB_HOME, "and stays put");

    app.active_tab = TAB_SETTINGS;
    handle_key(&mut app, Key::Esc);
    assert_eq!(app.active_tab, TAB_HOME, "Esc on settings navigates back");
}

#[test]
fn u_means_rollback_on_settings_and_update_notice_everywhere_else() {
    let mut app = app();
    app.active_tab = TAB_HOME;
    app.available_update = None;

    // Nothing parked, so this is a no-op rather than a modal.
    handle_key(&mut app, Key::Char('u'));
    assert!(app.pending_confirm.is_none());

    app.active_tab = TAB_SETTINGS;
    app.safety.backup_records.clear();
    handle_key(&mut app, Key::Char('u'));
    // No backups to roll back, so it explains itself instead.
    assert!(app.pending_confirm.is_none());
    assert!(app.status_message.is_some());
}

#[test]
fn b_hands_the_arrow_keys_to_the_backup_list_and_back() {
    let mut app = app();
    app.active_tab = TAB_SETTINGS;
    app.safety.backup_records = vec![backup("a"), backup("b"), backup("c")];
    app.select_setting(SettingId::CreateVssBeforeRepair);

    // Focus starts on the settings list.
    handle_key(&mut app, Key::Down);
    assert_eq!(app.selected_setting(), SettingId::AutoBackupRegistry);
    assert_eq!(
        app.safety.selected_backup_index, 0,
        "the backup list stayed put"
    );

    handle_key(&mut app, Key::Char('b'));
    handle_key(&mut app, Key::Down);
    assert_eq!(app.safety.selected_backup_index, 1);
    assert_eq!(
        app.selected_setting(),
        SettingId::AutoBackupRegistry,
        "the settings list stayed put"
    );

    // While backups hold focus, the setting editors are inert.
    let before = app.config.temp_clean_threshold_mb;
    app.select_setting(SettingId::TempCleanThresholdMb);
    handle_key(&mut app, Key::Char('+'));
    assert_eq!(app.config.temp_clean_threshold_mb, before);
    handle_key(&mut app, Key::Enter);
    assert!(
        app.overlays.setting_input.is_none(),
        "Enter opens no input dialog"
    );

    // Esc gives the arrow keys back before it navigates anywhere.
    handle_key(&mut app, Key::Esc);
    assert!(!app.backups_focused());
    assert_eq!(app.active_tab, TAB_SETTINGS, "and stays on the tab");

    handle_key(&mut app, Key::Esc);
    assert_eq!(app.active_tab, TAB_HOME);
}

/// Enter and the arrow keys moved through the introduction a moment
/// ago. On the question that follows it they must not be a yes.
#[test]
fn no_key_agrees_to_usage_data_and_esc_declines() {
    for key in [
        Key::Enter,
        Key::Right,
        Key::Left,
        Key::Char(' '),
        Key::Char('y'),
        Key::Char('s'),
        Key::Tab,
        Key::F7,
    ] {
        let mut app = app();
        app.usage.question = true;
        let mode = app.config.advanced_mode;
        handle_key(&mut app, key);
        assert!(app.usage.question, "{key:?} left the question");
        assert!(!app.config.share_usage_data, "{key:?} agreed");
        assert!(!app.scan.is_scanning, "{key:?} reached the window behind");
        assert_eq!(app.config.advanced_mode, mode);
    }

    let mut app = app();
    app.usage.question = true;
    app.usage.preview = Some("[]".to_string());
    handle_key(&mut app, Key::Esc);
    assert!(
        app.usage.preview.is_none(),
        "the first Esc closes the preview"
    );
    assert!(app.usage.question);
    handle_key(&mut app, Key::Esc);
    assert!(!app.usage.question);
    assert!(!app.config.share_usage_data);
}

#[test]
fn b_does_nothing_outside_the_settings_tab() {
    let mut app = app();
    app.active_tab = TAB_HOME;

    handle_key(&mut app, Key::Char('b'));
    assert!(!app.backups_focused());
}

#[test]
fn number_keys_reach_both_views_and_ignore_the_retired_ones() {
    let mut app = app();

    for (key, expected) in [('1', TAB_HOME), ('2', TAB_SETTINGS)] {
        handle_key(&mut app, Key::Char(key));
        assert_eq!(
            app.active_tab, expected,
            "'{key}' should open view {expected}"
        );
    }

    // '3' to '5' used to reach the triage, repair and settings tabs, which
    // are gone. They must not move the user anywhere.
    for key in ['3', '4', '5'] {
        handle_key(&mut app, Key::Char(key));
        assert_eq!(app.active_tab, TAB_SETTINGS, "'{key}' is no longer bound");
    }
}

#[test]
fn space_toggles_the_selected_issue_on_the_findings_view() {
    let mut app = app_with_issues();
    app.active_tab = TAB_HOME;
    app.selected_filtered_index = 0;
    assert!(app.issues[0].is_selected, "issues start selected");

    handle_key(&mut app, Key::Char(' '));
    assert!(!app.issues[0].is_selected);

    handle_key(&mut app, Key::Char(' '));
    assert!(app.issues[0].is_selected);
}

#[test]
fn dry_run_toggles_and_reports_itself() {
    let mut app = app();
    assert!(!app.dry_run);

    handle_key(&mut app, Key::Char('d'));
    assert!(app.dry_run);
    assert!(app.status_message.is_some());

    handle_key(&mut app, Key::Char('D'));
    assert!(!app.dry_run);
}

#[test]
fn quit_is_bound_in_both_cases() {
    for c in ['q', 'Q'] {
        let mut app = app();
        handle_key(&mut app, Key::Char(c));
        assert!(app.should_quit, "'{c}' should quit");
    }
}

#[test]
fn f7_switches_modes_from_either_view() {
    let mut app = app();
    for tab in [TAB_HOME, TAB_SETTINGS] {
        app.active_tab = tab;
        handle_key(&mut app, Key::F7);
        assert!(
            !app.config.advanced_mode,
            "F7 on view {tab} leaves Advanced"
        );
        handle_key(&mut app, Key::F7);
        assert!(app.config.advanced_mode, "F7 on view {tab} comes back");
        assert_eq!(app.active_tab, tab);
    }
}

/// A question on screen outranks the mode, like every other key.
#[test]
fn f7_waits_while_a_dialog_is_open() {
    let mut app = app();
    app.pending_confirm = Some(ConfirmRequest::Remove);
    handle_key(&mut app, Key::F7);
    assert!(app.config.advanced_mode);

    app.pending_confirm = None;
    app.overlays.show_help = true;
    handle_key(&mut app, Key::F7);
    assert!(app.config.advanced_mode);
}

/// Easy mode draws no ticks, no filters and no simulation switch, so the
/// keys for them must not change anything behind the user's back.
#[test]
fn easy_mode_leaves_the_keys_for_hidden_controls_inert() {
    let mut app = app_with_issues();
    app.config.advanced_mode = false;
    app.active_tab = TAB_HOME;

    for key in ['n', 'N', 'c', 'w', 'i', 'm', '/', ' ', 'd', 'j'] {
        handle_key(&mut app, Key::Char(key));
    }
    handle_key(&mut app, Key::Enter);
    handle_key(&mut app, Key::End);

    assert!(app.issues.iter().all(|i| i.is_selected), "nothing unticked");
    assert!(!app.has_active_filters(), "nothing filtered");
    assert!(!app.overlays.focus_search, "no search box to focus");
    assert!(!app.dry_run, "simulation untouched");
    assert_eq!(app.selected_filtered_index, 0, "the cursor did not move");

    // What the page does show still answers.
    handle_key(&mut app, Key::Char('2'));
    assert_eq!(app.active_tab, TAB_SETTINGS);
    handle_key(&mut app, Key::Char('?'));
    assert!(app.overlays.show_help);
}

/// The introduction covers the whole window, so no key may reach what is
/// behind it: nothing there is on screen to show what the key did.
#[test]
fn the_introduction_answers_its_own_keys_and_no_others() {
    let mut app = app_with_issues();
    app.config.advanced_mode = false;
    app.active_tab = TAB_HOME;
    app.overlays.welcome = Some(0);

    for key in "sSrRfFdDqQ?12eEuUaAnNbB ".chars() {
        handle_key(&mut app, Key::Char(key));
    }
    for key in [
        Key::F7,
        Key::Tab,
        Key::BackTab,
        Key::Up,
        Key::Down,
        Key::PageDown,
        Key::End,
        Key::Unbound,
    ] {
        handle_key(&mut app, key);
    }
    assert_eq!(app.overlays.welcome, Some(0), "still on its first page");
    assert!(
        !app.scan.is_scanning && !app.repair.is_fixing,
        "nothing started"
    );
    assert_eq!(app.active_tab, TAB_HOME);
    assert!(!app.config.advanced_mode, "F7 switched nothing");
    assert!(!app.overlays.show_help && !app.should_quit && !app.dry_run);
    assert!(app.issues.iter().all(|i| i.is_selected), "nothing unticked");

    handle_key(&mut app, Key::Enter);
    assert_eq!(app.overlays.welcome, Some(1));
    handle_key(&mut app, Key::Right);
    assert_eq!(app.overlays.welcome, Some(2));
    handle_key(&mut app, Key::Left);
    assert_eq!(app.overlays.welcome, Some(1));
    handle_key(&mut app, Key::Backspace);
    assert_eq!(app.overlays.welcome, Some(0));
    handle_key(&mut app, Key::Esc);
    assert_eq!(app.overlays.welcome, None, "Esc skips it");

    // And the window's own keys answer again.
    handle_key(&mut app, Key::Char('?'));
    assert!(app.overlays.show_help);
}

/// Enter on the last page is its own button, Get started.
#[test]
fn enter_on_the_last_page_of_the_introduction_leaves_it() {
    let mut app = app();
    app.overlays.welcome = Some(crate::app::welcome::PAGES - 1);
    handle_key(&mut app, Key::Enter);
    assert_eq!(app.overlays.welcome, None);
}

/// The settings view looks the same in both modes, so it keys the same.
#[test]
fn easy_mode_keeps_the_settings_view_keys() {
    let mut app = app();
    app.config.advanced_mode = false;
    app.active_tab = TAB_SETTINGS;
    app.select_setting(SettingId::CreateVssBeforeRepair);

    handle_key(&mut app, Key::Down);
    assert_eq!(app.selected_setting(), SettingId::AutoBackupRegistry);
    handle_key(&mut app, Key::Char('b'));
    assert!(app.backups_focused());
}

#[test]
fn unbound_keys_are_ignored() {
    let mut app = app();
    let before = app.active_tab;

    for code in [Key::Unbound, Key::Char('§')] {
        handle_key(&mut app, code);
    }

    assert_eq!(app.active_tab, before);
    assert!(!app.should_quit);
    assert!(!app.overlays.show_help);
}

#[test]
fn setting_input_modal_swallows_shortcuts_and_cancels_on_esc() {
    let mut app = app();
    app.config.temp_clean_threshold_mb = 500;
    app.active_tab = TAB_SETTINGS;
    app.select_setting(SettingId::TempCleanThresholdMb);
    assert_eq!(app.config.temp_clean_threshold_mb, 500);

    // Enter opens input modal
    handle_key(&mut app, Key::Enter);
    assert!(app.overlays.setting_input.is_some());

    // Shortcuts behind the modal are swallowed
    handle_key(&mut app, Key::Char('q'));
    handle_key(&mut app, Key::Char('s'));
    assert!(!app.should_quit, "modal swallows 'q'");
    assert!(!app.scan.is_scanning, "modal swallows 's'");

    // Esc cancels without saving
    handle_key(&mut app, Key::Esc);
    assert!(app.overlays.setting_input.is_none());
    assert_eq!(app.config.temp_clean_threshold_mb, 500);
}

#[test]
fn triage_navigation_keys() {
    let mut app = app();
    app.active_tab = TAB_HOME;
    for i in 0..15 {
        app.issues.push(Issue::new(
            format!("iss_{i}"),
            "sys",
            format!("Issue {i}"),
            "Category",
            Severity::Info,
            RiskScore::Low,
            "Desc",
            "Details",
            "Fix",
            vec![],
        ));
    }

    assert_eq!(app.selected_filtered_index, 0);

    handle_key(&mut app, Key::Down);
    assert_eq!(app.selected_filtered_index, 1);

    handle_key(&mut app, Key::Char('j'));
    assert_eq!(app.selected_filtered_index, 2);

    handle_key(&mut app, Key::Up);
    assert_eq!(app.selected_filtered_index, 1);

    handle_key(&mut app, Key::Char('k'));
    assert_eq!(app.selected_filtered_index, 0);

    handle_key(&mut app, Key::End);
    assert_eq!(app.selected_filtered_index, 14);

    handle_key(&mut app, Key::Home);
    assert_eq!(app.selected_filtered_index, 0);

    handle_key(&mut app, Key::PageDown);
    assert_eq!(app.selected_filtered_index, 10);

    handle_key(&mut app, Key::PageDown);
    assert_eq!(app.selected_filtered_index, 14);

    handle_key(&mut app, Key::PageUp);
    assert_eq!(app.selected_filtered_index, 4);

    handle_key(&mut app, Key::PageUp);
    assert_eq!(app.selected_filtered_index, 0);
}
