use super::*;
use crate::app::{ConfirmRequest, TAB_COUNT};
use crate::config::SettingId;
use crate::engine::issue::{Issue, RiskScore};
use crate::safety::reg_backup::BackupRecord;

fn backup(id: &str) -> BackupRecord {
    BackupRecord {
        id: id.to_string(),
        timestamp: "2026-01-01 12:00:00".to_string(),
        description: format!("backup {id}"),
        key_path: format!(r"HKCU\Test\{id}"),
        file_path: format!(r"C:\backups\{id}.reg"),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    }
}

fn app() -> App {
    let mut app = App::new();
    app.issues.clear();
    app.config.advanced_mode = true;
    app
}

fn sample_issue(id: &str, module: &str, severity: Severity) -> Issue {
    Issue::new(
        id,
        module,
        format!("Title {id}"),
        "Category",
        severity,
        RiskScore::Low,
        "description",
        "details",
        "fix",
        vec![],
    )
}

fn app_with_issues() -> App {
    let mut app = app();
    app.issues = vec![
        sample_issue("a", "network", Severity::Critical),
        sample_issue("b", "storage", Severity::Warning),
    ];
    app
}

#[test]
fn modals_and_overlays_absorb_shortcuts_and_only_accept_own_keys() {
    // 1. Pending confirmation absorbs arbitrary keys, dismisses on Esc/n/N, confirms on y.
    let mut a = app();
    a.open_confirm(ConfirmRequest::Remove);
    for key in [
        Key::Char('q'),
        Key::Char(' '),
        Key::Enter,
        Key::Char('j'),
        Key::F7,
    ] {
        handle_key(&mut a, key);
        assert!(
            a.pending_confirm().is_some(),
            "{key:?} must not close modal"
        );
    }
    assert!(!a.should_quit && a.config.advanced_mode);

    for dismiss in [Key::Esc, Key::Char('n'), Key::Char('N')] {
        a.open_confirm(ConfirmRequest::Remove);
        handle_key(&mut a, dismiss);
        assert!(a.pending_confirm().is_none(), "{dismiss:?} must dismiss");
    }

    a.open_confirm(ConfirmRequest::UpdateAvailable {
        current_version: "0.1.0".into(),
        latest_version: "0.2.0".into(),
        release_url: "https://example.com".into(),
        download: None,
    });
    handle_key(&mut a, Key::Char('y'));
    assert!(a.pending_confirm().is_none());

    // 2. Help overlay absorbs navigation/mode keys and closes on Esc.
    let mut a = app();
    a.open_help();
    a.active_tab = TAB_HOME;
    handle_key(&mut a, Key::Char('2'));
    handle_key(&mut a, Key::F7);
    assert!(a.is_help_open() && a.active_tab == TAB_HOME && a.config.advanced_mode);
    handle_key(&mut a, Key::Esc);
    assert!(!a.is_help_open());

    // 3. SettingInput modal absorbs global shortcuts and cancels without saving on Esc.
    let mut a = app();
    a.config.temp_clean_threshold_mb = 500;
    a.active_tab = TAB_SETTINGS;
    a.select_setting(SettingId::TempCleanThresholdMb);
    handle_key(&mut a, Key::Enter);
    assert!(a.setting_input().is_some());
    handle_key(&mut a, Key::Char('q'));
    handle_key(&mut a, Key::Char('s'));
    assert!(!a.should_quit && !a.scan.is_scanning);
    handle_key(&mut a, Key::Esc);
    assert!(a.setting_input().is_none() && a.config.temp_clean_threshold_mb == 500);
}

#[test]
fn active_modal_precedence_routes_esc_one_layer_at_a_time() {
    use crate::app::crash_offer::CrashOffer;
    use crate::utils::crash_report::Crash;

    let mut a = app();
    a.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    a.open_help();
    a.select_setting(SettingId::TempCleanThresholdMb);
    a.open_setting_input();
    a.open_usage_question();
    a.open_usage_preview();
    a.overlays.crash_offer = Some(CrashOffer {
        crash: Crash {
            when: chrono::Utc::now(),
            summary: "panic in test".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            windows: Some("Windows 11".into()),
            mode: Some("gui".into()),
            log: "trace".into(),
        },
        earlier: 0,
    });
    a.open_crash_report();
    a.open_confirm(ConfirmRequest::Remove);

    let expected_order = [
        ActiveModalKind::Confirm,
        ActiveModalKind::CrashReport,
        ActiveModalKind::UsagePreview,
        ActiveModalKind::UsageConsent,
        ActiveModalKind::SettingInput,
        ActiveModalKind::Help,
    ];
    for expected in expected_order {
        assert_eq!(a.active_modal_kind(), Some(expected));
        // Unrelated shortcuts never leak to lower layers or main shell.
        handle_key(&mut a, Key::Char('s'));
        assert!(!a.scan.is_scanning);
        handle_key(&mut a, Key::Esc);
    }
    assert_eq!(a.active_modal_kind(), None);
    assert!(!a.dialog_open());
}

#[test]
fn usage_consent_modal_blocks_all_shortcuts_and_esc_declines() {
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
        let mut a = app();
        a.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        a.open_usage_question();
        let mode = a.config.advanced_mode;
        handle_key(&mut a, key);
        assert!(a.usage_consent().is_some() && !a.config.share_usage_data);
        assert!(!a.scan.is_scanning && a.config.advanced_mode == mode);
    }

    let mut a = app();
    a.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
    a.open_usage_question();
    a.open_usage_preview();
    handle_key(&mut a, Key::Esc);
    assert!(a.usage_preview().is_none() && a.usage_consent().is_some());
    handle_key(&mut a, Key::Esc);
    assert!(a.usage_consent().is_none() && !a.config.share_usage_data);
}

#[test]
fn global_navigation_mode_toggle_quit_and_unbound_keys() {
    // Tab/BackTab wrap tabs; the arrows, 'h' and 'l' (live log toggle) stay put.
    let mut a = app();
    for (key, expected) in [
        (Key::Right, 0),
        (Key::Left, 0),
        (Key::Char('h'), 0),
        (Key::Char('l'), 0),
        (Key::Tab, 1),
        (Key::Tab, 0),
        (Key::BackTab, TAB_COUNT - 1),
        (Key::Left, TAB_COUNT - 1),
        (Key::Char('2'), TAB_SETTINGS),
        (Key::Char('3'), TAB_SETTINGS),
        (Key::Char('4'), TAB_SETTINGS),
        (Key::Char('5'), TAB_SETTINGS),
        (Key::Char('1'), TAB_HOME),
    ] {
        handle_key(&mut a, key);
        assert_eq!(a.active_tab, expected, "after {key:?}");
    }

    // F7 switches modes on both views without changing active_tab.
    for tab in [TAB_HOME, TAB_SETTINGS] {
        a.active_tab = tab;
        handle_key(&mut a, Key::F7);
        assert!(!a.config.advanced_mode && a.active_tab == tab);
        handle_key(&mut a, Key::F7);
        assert!(a.config.advanced_mode && a.active_tab == tab);
    }

    // Unbound keys do nothing.
    for key in [Key::Unbound, Key::Char('§')] {
        handle_key(&mut a, key);
    }
    assert!(!a.should_quit && !a.is_help_open());

    // Both 'q' and 'Q' quit.
    for c in ['q', 'Q'] {
        let mut q = app();
        handle_key(&mut q, Key::Char(c));
        assert!(q.should_quit);
    }
}

#[test]
fn findings_view_selection_filters_dry_run_and_cursor_keys() {
    let mut a = app_with_issues();
    a.issues[0].is_selected = false;

    // Selection, search focus, and severity filter keys are inert on Settings tab.
    a.active_tab = TAB_SETTINGS;
    for key in [
        Key::Char('a'),
        Key::Char('n'),
        Key::Char('/'),
        Key::Char('c'),
    ] {
        handle_key(&mut a, key);
    }
    assert!(!a.issues[0].is_selected && a.issues[1].is_selected);
    assert!(a.search_focus_tick() == 0 && a.severity_filter().is_none());

    // On Home tab: a/n/Space toggle selection, / focuses search, c toggles filter, d/D toggle dry_run.
    a.active_tab = TAB_HOME;
    handle_key(&mut a, Key::Char('a'));
    assert!(a.issues.iter().all(|i| i.is_selected));
    handle_key(&mut a, Key::Char(' '));
    assert!(!a.issues[0].is_selected);
    handle_key(&mut a, Key::Char(' '));
    assert!(a.issues[0].is_selected);
    handle_key(&mut a, Key::Char('n'));
    assert!(a.issues.iter().all(|i| !i.is_selected));

    handle_key(&mut a, Key::Char('/'));
    assert!(a.search_focus_tick() > 0 && a.search_query().is_empty());

    handle_key(&mut a, Key::Char('c'));
    assert_eq!(a.severity_filter, Some(Severity::Critical));
    handle_key(&mut a, Key::Esc);
    assert!(!a.has_active_filters() && a.active_tab == TAB_HOME);

    handle_key(&mut a, Key::Char('d'));
    assert!(a.dry_run && a.status_message.is_some());
    handle_key(&mut a, Key::Char('D'));
    assert!(!a.dry_run);

    // Esc on Settings returns to Home.
    a.active_tab = TAB_SETTINGS;
    handle_key(&mut a, Key::Esc);
    assert_eq!(a.active_tab, TAB_HOME);

    // Cursor navigation across 15 issues, and locked while scanning.
    let mut nav = app();
    nav.active_tab = TAB_HOME;
    nav.issues = (0..15)
        .map(|i| sample_issue(&format!("iss_{i}"), "sys", Severity::Info))
        .collect();
    for (key, expected) in [
        (Key::Down, 1),
        (Key::Char('j'), 2),
        (Key::Up, 1),
        (Key::Char('k'), 0),
        (Key::End, 14),
        (Key::Home, 0),
        (Key::PageDown, 10),
        (Key::PageDown, 14),
        (Key::PageUp, 4),
        (Key::PageUp, 0),
    ] {
        handle_key(&mut nav, key);
        assert_eq!(nav.selected_filtered_index, expected, "after {key:?}");
    }

    nav.selected_filtered_index = 1;
    nav.scan.is_scanning = true;
    for key in [
        Key::Down,
        Key::Char('j'),
        Key::Up,
        Key::Char('k'),
        Key::Home,
        Key::End,
        Key::PageUp,
        Key::PageDown,
    ] {
        handle_key(&mut nav, key);
        assert_eq!(
            nav.selected_filtered_index, 1,
            "locked while scanning: {key:?}"
        );
    }
    nav.scan.is_scanning = false;
    handle_key(&mut nav, Key::Down);
    assert_eq!(nav.selected_filtered_index, 2);
}

#[test]
fn settings_tab_adjustments_backup_focus_and_u_key() {
    let mut a = app();
    a.active_tab = TAB_HOME;
    handle_key(&mut a, Key::Char('b'));
    assert!(!a.backups_focused());
    handle_key(&mut a, Key::Char('u'));
    assert!(a.pending_confirm().is_none());

    a.active_tab = TAB_SETTINGS;
    a.safety.backup_records = vec![backup("a"), backup("b"), backup("c")];
    a.select_setting(SettingId::TempCleanThresholdMb);
    let initial = a.config.temp_clean_threshold_mb;
    for (key, expected) in [
        (Key::Char('+'), initial + 100),
        (Key::Char('-'), initial),
        (Key::Char(']'), initial + 100),
        (Key::Char('['), initial),
    ] {
        handle_key(&mut a, key);
        assert_eq!(a.config.temp_clean_threshold_mb, expected);
    }

    // 'b' hands arrows to backup list and blocks setting edits; Esc restores focus first.
    a.select_setting(SettingId::CreateVssBeforeRepair);
    handle_key(&mut a, Key::Down);
    assert_eq!(a.selected_setting(), SettingId::AutoBackupRegistry);
    assert_eq!(a.safety.selected_backup_index, 0);

    handle_key(&mut a, Key::Char('b'));
    handle_key(&mut a, Key::Down);
    assert_eq!(a.safety.selected_backup_index, 1);
    assert_eq!(a.selected_setting(), SettingId::AutoBackupRegistry);

    a.select_setting(SettingId::TempCleanThresholdMb);
    handle_key(&mut a, Key::Char('+'));
    handle_key(&mut a, Key::Enter);
    assert_eq!(a.config.temp_clean_threshold_mb, initial);
    assert!(a.setting_input().is_none());

    handle_key(&mut a, Key::Esc);
    assert!(!a.backups_focused() && a.active_tab == TAB_SETTINGS);
    handle_key(&mut a, Key::Esc);
    assert_eq!(a.active_tab, TAB_HOME);

    // 'u' on Settings with no backups surfaces status instead of confirm modal.
    a.active_tab = TAB_SETTINGS;
    a.safety.backup_records.clear();
    a.status_message = None;
    handle_key(&mut a, Key::Char('u'));
    assert!(a.pending_confirm().is_none() && a.status_message.is_some());
}

#[test]
fn easy_mode_disables_hidden_home_controls_but_keeps_settings_and_help() {
    let mut a = app_with_issues();
    a.config.advanced_mode = false;
    a.active_tab = TAB_HOME;

    for key in [
        Key::Char('n'),
        Key::Char('N'),
        Key::Char('c'),
        Key::Char('w'),
        Key::Char('i'),
        Key::Char('m'),
        Key::Char('/'),
        Key::Char(' '),
        Key::Char('d'),
        Key::Char('j'),
        Key::Enter,
        Key::End,
    ] {
        handle_key(&mut a, key);
    }
    assert!(a.issues.iter().all(|i| i.is_selected));
    assert!(!a.has_active_filters() && a.search_focus_tick() == 0 && !a.dry_run);
    assert_eq!(a.selected_filtered_index(), 0);

    handle_key(&mut a, Key::Char('?'));
    assert!(a.is_help_open());
    handle_key(&mut a, Key::Esc);

    handle_key(&mut a, Key::Char('2'));
    assert_eq!(a.active_tab, TAB_SETTINGS);
    a.select_setting(SettingId::CreateVssBeforeRepair);
    handle_key(&mut a, Key::Down);
    assert_eq!(a.selected_setting(), SettingId::AutoBackupRegistry);
    handle_key(&mut a, Key::Char('b'));
    assert!(a.backups_focused());
}
