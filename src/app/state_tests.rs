use super::*;
use crate::app::MAX_LOG_LINES;
use crate::app::test_helpers::test_issue;
use crate::engine::issue::Severity;
use crate::modules::clock_restart::RESTART_OVERDUE;

fn saved_before_restart(issues: Vec<Issue>) -> ScanState {
    ScanState {
        boot_id: crate::app::scan_state::current_boot_id().map(|id| id.wrapping_add(1)),
        boot_time_secs: Some(0),
        ..ScanState::new(90, issues, vec![], None)
    }
}

fn still_open(saved: ScanState) -> Vec<String> {
    App::build(
        AppConfig::default(),
        ConfigStatus::Missing,
        Some(saved),
        Arc::new(InertDesktopHost),
    )
    .issues
    .into_iter()
    .filter(|i| !i.is_fixed)
    .map(|i| i.id)
    .collect()
}

#[test]
fn restart_pending_carry_over_and_post_restart_settling() {
    let mut app = App::new();
    app.issues = vec![test_issue("dns", "network", Severity::Info)];
    assert!(!app.restart_pending());
    app.issues.push(test_issue(
        REBOOT_PENDING,
        "windows_updates",
        Severity::Info,
    ));
    assert!(app.restart_pending());

    let mut left_out = test_issue("dns", "network", Severity::Info);
    left_out.is_selected = false;
    let mut emptied = test_issue("sys_clean_recycle_bin", "system_cleaner", Severity::Info);
    emptied.is_fixed = true;
    let mut bin_again = test_issue("sys_clean_recycle_bin", "system_cleaner", Severity::Info);
    bin_again.is_selected = false;
    let mut fresh = vec![test_issue("dns", "network", Severity::Info), bin_again];
    carry_over(&mut fresh, &[left_out, emptied]);
    assert!(!fresh[0].is_selected && !fresh[1].is_selected);

    let mut waiting = vec![
        test_issue("chkdsk", "storage", Severity::Info),
        test_issue(REBOOT_PENDING, "windows_updates", Severity::Info),
    ];
    waiting[0].is_reboot_pending = true;
    settle_after_restart(&mut waiting);
    assert!(!waiting.iter().any(waits_for_restart) && waiting.iter().all(|i| i.is_fixed));

    let advice = test_issue(RESTART_OVERDUE, "clock_restart", Severity::Info).with_advice_only();
    let windows = crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");
    assert!(still_open(saved_before_restart(vec![advice, windows])).is_empty());
    let mut fast =
        test_issue(RESTART_OVERDUE, "clock_restart", Severity::Warning).with_requires_reboot(true);
    fast.is_selected = false;
    assert_eq!(
        still_open(saved_before_restart(vec![fast])),
        [RESTART_OVERDUE]
    );
}

#[test]
fn time_left_report_export_log_eviction_and_live_health() {
    let min = |m: u64| Duration::from_secs(m * 60);
    for (el, pct, exp) in [
        (min(3), 30.0, Some(min(7))),
        (min(9), 100.0, Some(Duration::ZERO)),
        (min(2), 0.5, None),
        (min(30), 10.0, None),
    ] {
        assert_eq!(time_left(el, pct), exp);
    }

    let mut app = App::new();
    app.export_report_with_notice();
    let path = app.report_in_status().expect("export").to_path_buf();
    assert!(path.starts_with(std::env::temp_dir()) && path.exists());
    let _ = std::fs::remove_file(path);
    app.status_message = Some("Ready".into());
    assert!(app.report_in_status().is_none());

    app.scan.log_messages.clear();
    for i in 0..(MAX_LOG_LINES + 5) {
        app.push_scan_log(format!("L{i}"));
    }
    assert_eq!(app.scan.log_messages.len(), MAX_LOG_LINES);
    assert_eq!(
        app.scan.log_messages.front().map(String::as_str),
        Some("L5")
    );

    app.issues = vec![
        test_issue("c", "network", Severity::Critical),
        test_issue("w", "network", Severity::Warning),
    ];
    assert_eq!(app.health_score(), 65);
    app.archive_issue(0);
    assert_eq!(app.health_score(), 90);
}

#[test]
fn mutation_guards_and_sync_without_runtime_are_safe() {
    let mut app = App::new();
    let mut rb = test_issue("chkdsk", "storage", Severity::Info);
    rb.is_reboot_pending = true;
    app.issues = vec![test_issue("dns", "network", Severity::Info), rb];
    app.safety.is_restoring = true;
    app.start_scan();
    app.start_repairs();
    app.archive_issue(0);
    app.show_reboot_notice();
    assert!(
        !app.scan.is_scanning
            && !app.repair.is_fixing
            && app.issues.len() == 2
            && app.export_report().is_err()
    );
    app.request_quit();
    assert!(!app.should_quit && app.quit_when_repairs_end);

    let mut sync = App::new();
    sync.issues = vec![test_issue("dns", "network", Severity::Info)];
    sync.start_scan();
    sync.start_repairs();
    sync.open_confirm(ConfirmRequest::Rollback {
        description: "b".into(),
        key_path: "k".into(),
        file_path: "f".into(),
        kind: crate::safety::reg_backup::BackupKind::Registry,
    });
    sync.confirm_pending_action();
    assert!(!sync.scan.is_scanning && !sync.repair.is_fixing && !sync.safety.is_restoring);
}

#[tokio::test]
async fn opening_settings_is_inert_and_legacy_cleanup_reports_outcomes() {
    let mut app = App::new();
    app.goto_tab(TAB_SETTINGS);
    for _ in 0..20 {
        app.process_background_events();
        if !app.safety.restore_points_loading {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!app.safety.restore_points_loading && app.safety.vss_restore_points.is_empty());

    for (outcome, told) in [
        (Ok(false), false),
        (Ok(true), true),
        (Err("denied".into()), true),
    ] {
        let host = crate::app::host::RecordingHost::shared();
        host.set_legacy_cleanup_result(outcome);
        let mut a = App::with_host(host);
        a.status_message = None;
        a.clean_up_legacy_registrations();
        let ev = tokio::time::timeout(Duration::from_secs(5), a.bg_rx.recv())
            .await
            .unwrap()
            .unwrap();
        a.bg_tx.send(ev).unwrap();
        a.process_background_events();
        assert_eq!(a.status_message.is_some(), told);
    }
}
