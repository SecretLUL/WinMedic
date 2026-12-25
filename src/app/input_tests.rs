use super::*;
use crate::app::test_helpers::{test_backup, test_issue};
use crate::app::{ConfirmRequest, SettingsPage};
use crate::config::SettingId;
use crate::safety::reg_backup::BackupKind;

fn app_with_issues() -> App {
    let mut app = App::new();
    app.issues = vec![
        test_issue("i1", "network", Severity::Critical),
        test_issue("i2", "storage", Severity::Warning),
    ];
    app
}

#[test]
fn modals_absorb_shortcuts_and_only_y_confirms() {
    let mut app = app_with_issues();
    app.open_confirm(ConfirmRequest::RestartRequired {
        issues: vec!["x".into()],
    });
    for k in [
        Key::Enter,
        Key::Char('j'),
        Key::Char(' '),
        Key::Char('q'),
        Key::Char('s'),
        Key::Tab,
    ] {
        handle_key(&mut app, k);
        assert!(app.pending_confirm().is_some() && !app.should_quit, "{k:?}");
    }
    handle_key(&mut app, Key::Esc);
    assert!(app.pending_confirm().is_none() && !app.should_quit);

    app.open_confirm(ConfirmRequest::RestartRequired {
        issues: vec!["x".into()],
    });
    handle_key(&mut app, Key::Char('y'));
    assert!(app.pending_confirm().is_none() && app.should_quit);

    // Usage consent modal absorbs shortcuts and Esc declines.
    let mut c = App::new();
    c.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    c.open_usage_question();
    for k in [Key::Enter, Key::Char('y'), Key::Char('s'), Key::F7] {
        handle_key(&mut c, k);
        assert!(c.usage_consent().is_some() && !c.config.share_usage_data);
    }
    handle_key(&mut c, Key::Esc);
    assert!(c.usage_consent().is_none() && !c.config.share_usage_data);

    // Help & SettingInput absorb unrelated keys and close on Esc.
    let mut h = App::new();
    h.open_help();
    handle_key(&mut h, Key::Char('s'));
    assert!(h.active_modal_kind() == Some(ActiveModalKind::Help) && !h.scan.is_scanning);
    handle_key(&mut h, Key::Char('?'));
    assert!(h.active_modal_kind().is_none());

    let mut inp = App::new();
    inp.select_setting(SettingId::TempCleanThresholdMb);
    inp.open_setting_input();
    handle_key(&mut inp, Key::Char('q'));
    assert!(inp.setting_input().is_some() && !inp.should_quit);
    handle_key(&mut inp, Key::Esc);
    assert!(inp.setting_input().is_none());
}

#[test]
fn active_modal_precedence_unwinds_one_layer_per_esc() {
    let mut app = App::new();
    app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    app.open_help();
    app.select_setting(SettingId::TempCleanThresholdMb);
    app.open_setting_input();
    app.open_usage_question();
    app.open_usage_preview();
    app.open_confirm(ConfirmRequest::RestartRequired {
        issues: vec!["x".into()],
    });
    for expected in [
        ActiveModalKind::Confirm,
        ActiveModalKind::UsagePreview,
        ActiveModalKind::UsageConsent,
        ActiveModalKind::SettingInput,
        ActiveModalKind::Help,
    ] {
        assert_eq!(app.active_modal_kind(), Some(expected));
        handle_key(&mut app, Key::Esc);
    }
    assert_eq!(app.active_modal_kind(), None);
}

#[test]
fn tab_settings_backup_focus_and_easy_mode_guards() {
    let mut app = app_with_issues();
    app.config.advanced_mode = true;
    for (key, tab, adv) in [
        (Key::Char('2'), TAB_SETTINGS, true),
        (Key::Char('1'), TAB_HOME, true),
        (Key::Tab, TAB_SETTINGS, true),
        (Key::BackTab, TAB_HOME, true),
        (Key::F7, TAB_HOME, false),
    ] {
        handle_key(&mut app, key);
        assert_eq!(
            (app.active_tab, app.config.advanced_mode),
            (tab, adv),
            "{key:?}"
        );
    }

    // Easy mode keeps hidden Home triage keys inert, while allowing Help and turning off dry-run.
    app.dry_run = true;
    handle_key(&mut app, Key::Char('n'));
    handle_key(&mut app, Key::Char('/'));
    handle_key(&mut app, Key::Char('c'));
    assert!(app.issues[0].is_selected && !app.has_active_filters() && app.search_focus_tick() == 0);
    handle_key(&mut app, Key::Char('d'));
    assert!(!app.dry_run);
    handle_key(&mut app, Key::Char('d'));
    assert!(!app.dry_run);
    handle_key(&mut app, Key::Char('?'));
    assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::Help));
    handle_key(&mut app, Key::Esc);

    // Settings backup focus isolates arrow/u keys; Esc unwinds focus then tab.
    app.config.advanced_mode = true;
    app.goto_tab(TAB_SETTINGS);
    app.open_settings_page(SettingsPage::Undo);
    app.safety.backup_records = vec![
        test_backup("a", BackupKind::Registry),
        test_backup("b", BackupKind::Registry),
    ];
    handle_key(&mut app, Key::Char('a'));
    handle_key(&mut app, Key::Char('n'));
    assert!(app.issues.iter().all(|i| i.is_selected));
    handle_key(&mut app, Key::Down);
    assert_eq!(app.safety.selected_backup_index, 1);
    handle_key(&mut app, Key::Esc);
    assert!(!app.backups_focused() && app.active_tab == TAB_SETTINGS);
    handle_key(&mut app, Key::Esc);
    assert_eq!(app.active_tab, TAB_HOME);
}
