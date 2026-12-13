use super::*;
use crate::app::MAX_LOG_LINES;
use crate::engine::issue::RiskScore;

fn finding(id: &str) -> Issue {
    Issue::new(
        id,
        "windows_updates",
        id,
        "Windows Update & Services",
        Severity::Info,
        RiskScore::Low,
        "",
        "",
        "",
        vec![],
    )
}

/// A repair waiting for the restart and the restart Windows queued itself
/// both keep the restart pending; nothing else does.
#[test]
fn a_restart_is_pending_for_repairs_and_for_windows() {
    let mut app = App::new();
    app.issues = vec![finding("dns")];
    assert!(!app.restart_pending());

    app.issues.push(finding(REBOOT_PENDING));
    assert!(app.restart_pending(), "Windows' own restart work");

    app.issues = vec![finding("chkdsk")];
    app.issues[0].is_reboot_pending = true;
    assert!(app.restart_pending(), "a repair waiting for it");
}

/// #261. The tick of a finding that is still open carries over; the
/// tick a finding was repaired with does not.
#[test]
fn only_an_open_finding_hands_its_tick_to_the_next_scan() {
    // Unticked by the user and still open: stays unticked.
    let mut left_out = finding("dns");
    left_out.is_selected = false;
    // The Recycle Bin starts unticked; ticked once and emptied.
    let mut emptied = finding("sys_clean_recycle_bin");
    emptied.is_selected = true;
    emptied.is_fixed = true;
    // Ticked by default, repaired after its restart, unticked by then.
    let mut settled = finding("storage_dirty_bit");
    settled.is_selected = false;
    settled.is_fixed = true;

    let mut bin_again = finding("sys_clean_recycle_bin");
    bin_again.is_selected = false;
    let mut fresh = vec![finding("dns"), bin_again, finding("storage_dirty_bit")];
    carry_over(&mut fresh, &[left_out, emptied, settled]);

    assert!(!fresh[0].is_selected, "the user's own choice");
    assert!(!fresh[1].is_selected, "the bin is not emptied unasked");
    assert!(fresh[2].is_selected, "as its check ticks it");
}

/// A restart settles what waited for it, and nothing else.
#[test]
fn a_restart_settles_what_waited_for_it() {
    let mut issues = vec![finding("chkdsk"), finding(REBOOT_PENDING), finding("dns")];
    issues[0].is_reboot_pending = true;

    settle_after_restart(&mut issues);

    assert!(issues[0].is_fixed && !issues[0].is_reboot_pending);
    assert!(issues[1].is_fixed);
    assert!(!issues[2].is_fixed, "a finding a restart does not touch");
    assert!(!issues.iter().any(waits_for_restart));
}

/// A background scan saved while the window was open: no restart can
/// have happened in between, so a repair that waited for one still does,
/// reported again or not.
#[test]
fn a_background_scan_keeps_the_repairs_waiting_for_the_restart() {
    let mut app = App::new();
    app.issues = vec![finding("pagefile_disabled"), finding("storage_dirty_bit")];
    for issue in &mut app.issues {
        issue.is_reboot_pending = true;
        issue.is_selected = false;
    }

    app.take_in_background_scan(ScanState::new(
        0,
        vec![finding("storage_dirty_bit"), finding("dns")],
        Vec::new(),
        None,
    ));

    let ids: Vec<&str> = app.issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["storage_dirty_bit", "dns", "pagefile_disabled"]);
    assert_eq!(app.repairs_waiting_for_restart(), 2);
    assert!(!app.issues[0].is_selected);
}

/// `issues` saved before Windows last started.
fn saved_before_a_restart(issues: Vec<Issue>) -> ScanState {
    ScanState {
        boot_id: crate::app::scan_state::current_boot_id().map(|id| id.wrapping_add(1)),
        boot_time_secs: Some(0),
        ..ScanState::new(90, issues, Vec::new(), None)
    }
}

fn still_open(saved: ScanState) -> Vec<String> {
    let app = App::build(
        AppConfig::default(),
        ConfigStatus::Missing,
        Some(saved),
        false,
    );
    assert!(app.scan.archived_issues.is_empty());
    app.issues
        .iter()
        .filter(|i| !i.is_fixed)
        .map(|i| i.id.clone())
        .collect()
}

/// The overdue restart as the clock module reports it: advice with Fast
/// Startup off, the repair that turns it off with Fast Startup on.
fn restart_overdue(severity: Severity) -> Issue {
    Issue::new(
        RESTART_OVERDUE,
        "clock_restart",
        "Windows has not restarted in 20 days",
        "Clock & Restart",
        severity,
        RiskScore::Low,
        "",
        "",
        "Restart Windows (Start -> Power -> Restart)",
        vec![],
    )
}

/// #159: told to restart, the user restarted. The advice is settled
/// with Windows' own pending restart, not open until the next scan.
#[test]
fn a_restart_settles_the_advice_to_restart() {
    let advice = restart_overdue(Severity::Info).with_advice_only();
    let windows = crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");

    let open = still_open(saved_before_a_restart(vec![advice, windows]));

    assert!(open.is_empty(), "still open after the restart: {open:?}");
}

/// 0.8.0 offered it as a repair: "repaired", it waited for the restart.
/// It loads as advice, and the restart settles it all the same.
#[test]
fn a_restart_settles_the_overdue_restart_0_8_0_repaired() {
    let mut old = restart_overdue(Severity::Info).with_requires_reboot(true);
    old.is_reboot_pending = true;
    old.is_selected = false;
    let path = std::env::temp_dir().join(format!(
        "winmedic_state_overdue_0_8_0_{}.json",
        std::process::id()
    ));
    ScanState::new(90, vec![old], Vec::new(), None)
        .save_to(&path)
        .unwrap();
    let loaded = ScanState::load_from(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(loaded.issues[0].advice_only && !loaded.issues[0].is_reboot_pending);

    let open = still_open(saved_before_a_restart(loaded.issues));

    assert!(open.is_empty(), "still open after the restart: {open:?}");
}

/// With Fast Startup on, a "shut down" and start does not reset the
/// uptime; the next scan tells whether Windows really restarted.
#[test]
fn a_restart_leaves_the_overdue_restart_with_fast_startup_to_the_scan() {
    let mut fast = restart_overdue(Severity::Warning).with_requires_reboot(true);
    fast.is_selected = false;

    let open = still_open(saved_before_a_restart(vec![fast]));

    assert_eq!(open, [RESTART_OVERDUE]);
}

#[test]
fn the_time_left_follows_the_pace_so_far() {
    let minutes = |m: u64| Duration::from_secs(m * 60);
    assert_eq!(time_left(minutes(3), 30.0), Some(minutes(7)));
    assert_eq!(time_left(minutes(4), 80.0), Some(minutes(1)));
    assert_eq!(time_left(minutes(9), 100.0), Some(Duration::ZERO));
}

#[test]
fn too_little_progress_gives_no_estimate() {
    let minutes = |m: u64| Duration::from_secs(m * 60);
    assert_eq!(time_left(minutes(2), 0.5), None);
    assert_eq!(time_left(minutes(30), 10.0), None, "4h30m is no estimate");
}

/// Into the temp folder: the real reports folder is the front end's.
#[test]
fn test_app_export_report() {
    let mut app = App::new();
    let res = app.export_report();
    assert!(res.is_ok());
    let path = res.unwrap();
    assert!(path.starts_with(std::env::temp_dir()), "{}", path.display());
    assert!(path.exists());
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("WinMedic Diagnostic Report"));
    let _ = std::fs::remove_file(path);
}

#[test]
fn the_scan_log_evicts_its_oldest_lines_once_it_is_full() {
    let mut app = App::new();
    app.scan.log_messages.clear();

    // Push 2100 messages (exceeding MAX_LOG_LINES = 2000)
    for i in 0..2100 {
        app.push_scan_log(format!("Log line {}", i));
    }

    assert_eq!(app.scan.log_messages.len(), MAX_LOG_LINES);
    // The first 100 messages should have been evicted; line 100 should be the oldest
    assert_eq!(
        app.scan.log_messages.front(),
        Some(&"Log line 100".to_string())
    );
    assert_eq!(
        app.scan.log_messages.back(),
        Some(&"Log line 2099".to_string())
    );
}

#[test]
fn test_tab_navigation_wrapping() {
    let mut app = App::new();
    app.active_tab = 0;

    app.prev_tab();
    assert_eq!(app.active_tab, TAB_COUNT - 1);

    app.next_tab();
    assert_eq!(app.active_tab, 0);

    app.next_tab();
    assert_eq!(app.active_tab, 1);
}

#[test]
fn test_app_persists_and_restores_scan_state() {
    let tmp = std::env::temp_dir().join(format!("winmedic_state_test_{}.json", std::process::id()));
    let mut app = App::new();
    app.issues = vec![Issue::new(
        "iss_1",
        "storage",
        "Low Disk Space",
        "Storage",
        Severity::Warning,
        RiskScore::Low,
        "Temp files are taking up too much space",
        "5 GB in temp directory",
        "Clean temp files",
        vec!["Delete temp files".to_string()],
    )];
    app.scan.health_score = 85;

    let state = ScanState::new(
        app.scan.health_score,
        app.issues.clone(),
        app.module_statuses.clone(),
        Some(5),
    );
    state.save_to(&tmp).unwrap();

    let loaded = ScanState::load_from(&tmp).expect("should load scan state");
    assert_eq!(loaded.health_score, 85);
    assert_eq!(loaded.issues.len(), 1);
    assert_eq!(loaded.issues[0].title, "Low Disk Space");
    assert_eq!(loaded.scan_duration_secs, Some(5));

    let _ = std::fs::remove_file(tmp);
}

#[test]
fn is_restoring_blocks_scan_repair_archive_reboot_quit_and_export() {
    let mut app = App::new();
    let mut reboot_issue = finding("chkdsk");
    reboot_issue.is_reboot_pending = true;
    app.issues = vec![finding("dns"), reboot_issue];
    app.safety.is_restoring = true;

    assert!(app.is_busy());
    assert!(app.is_mutating());

    app.start_scan();
    assert!(!app.scan.is_scanning);

    app.start_repairs();
    assert!(!app.repair.is_fixing);

    app.archive_issue(0);
    assert_eq!(app.issues.len(), 2, "archive blocked while restoring");

    app.show_reboot_notice();
    assert!(
        app.pending_confirm.is_none(),
        "reboot blocked while restoring"
    );

    assert!(
        app.export_report().is_err(),
        "export blocked while restoring"
    );

    app.request_quit();
    assert!(!app.should_quit, "immediate quit blocked while restoring");
    assert!(app.quit_when_repairs_end);
}

#[test]
fn is_updating_blocks_reboot_and_immediate_quit() {
    let mut app = App::new();
    let mut reboot_issue = finding("chkdsk");
    reboot_issue.is_reboot_pending = true;
    app.issues = vec![reboot_issue];
    app.is_updating = true;

    assert!(app.is_mutating());

    app.show_reboot_notice();
    assert!(
        app.pending_confirm.is_none(),
        "reboot blocked while updating"
    );

    app.request_quit();
    assert!(!app.should_quit, "immediate quit blocked while updating");
    assert!(app.quit_when_repairs_end);
}

#[test]
fn sync_calls_without_tokio_runtime_do_not_panic() {
    let mut app = App::new();
    app.issues = vec![finding("dns")];

    app.start_scan();
    assert!(!app.scan.is_scanning);

    app.start_repairs();
    assert!(!app.repair.is_fixing);

    app.pending_confirm = Some(ConfirmRequest::Rollback {
        description: "b1".to_string(),
        key_path: "HKCU\\Test".to_string(),
        file_path: "C:\\b1.reg".to_string(),
    });
    app.confirm_pending_action();
    assert!(!app.safety.is_restoring);
}

#[tokio::test]
async fn opening_settings_on_default_app_is_completely_inert() {
    let mut app = App::new();
    app.goto_tab(TAB_SETTINGS);
    // Inert `list_restore_points` resolves immediately to an empty Vec without
    // spawning PowerShell, and inert `list_backups` reads nothing from the host.
    for _ in 0..20 {
        app.process_background_events();
        if !app.safety.restore_points_loading {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!app.safety.restore_points_loading);
    assert!(app.safety.vss_restore_points.is_empty());
    assert!(app.safety.backup_records.is_empty());
}

#[tokio::test]
async fn poll_external_scan_updates_respects_helper_enabled_and_confirm_modal() {
    let mut app = App::new();
    app.system_actions.persist_scan_state = true;
    app.config.helper_enabled = false;

    app.poll_external_scan_updates();
    assert!(
        !app.scan.external_poll_in_flight,
        "polling must stay skipped when helper_enabled is false"
    );

    // Even with helper enabled, an open confirm dialog blocks polling and
    // prevents external scan events from mutating `issues`.
    app.config.helper_enabled = true;
    app.pending_confirm = Some(ConfirmRequest::Remove);
    app.poll_external_scan_updates();
    assert!(!app.scan.external_poll_in_flight);

    // And an ExternalScanChecked arriving while a confirm modal is open must
    // not mutate `issues`.
    app.issues = vec![finding("keep_me")];
    app.scan.last_timestamp = Some("2026-10-10 12:00:00".to_string());
    let mut incoming = ScanState::new(50, vec![finding("external")], Vec::new(), None);
    incoming.timestamp = "2026-10-10 13:00:00".to_string();
    app.bg_tx
        .send(BackgroundEvent::ExternalScanChecked {
            stamp: None,
            state: Some(incoming),
        })
        .unwrap();
    app.process_background_events();
    assert_eq!(app.issues.len(), 1);
    assert_eq!(app.issues[0].id, "keep_me");

    // Once modal closes, an older/stale timestamp must not replace newer results.
    app.pending_confirm = None;
    let mut stale = ScanState::new(50, vec![finding("stale")], Vec::new(), None);
    stale.timestamp = "2026-10-10 11:00:00".to_string();
    app.bg_tx
        .send(BackgroundEvent::ExternalScanChecked {
            stamp: None,
            state: Some(stale),
        })
        .unwrap();
    app.process_background_events();
    assert_eq!(app.issues.len(), 1);
    assert_eq!(app.issues[0].id, "keep_me");
}

#[test]
fn background_scan_clears_stale_scan_diff() {
    use crate::engine::scan_diff::{ScanDiff, ScanSnapshot};

    let mut app = App::new();
    let prev = ScanSnapshot::from_issues_at(&[finding("old")], 70, "2026-10-10 10:00:00");
    let curr = ScanSnapshot::from_issues_at(&[finding("keep_me")], 80, "2026-10-10 11:00:00");
    app.scan.last_diff = Some(ScanDiff::compute(&prev, &curr));
    assert!(app.scan.last_diff.is_some());

    let mut incoming = ScanState::new(90, vec![finding("from_helper")], Vec::new(), None);
    incoming.timestamp = "2026-10-10 12:00:00".to_string();
    app.take_in_background_scan(incoming);

    assert_eq!(
        app.scan.last_diff, None,
        "loading a background helper scan must clear stale ScanDiff from an earlier scan"
    );
    assert_eq!(app.issues.len(), 1);
    assert_eq!(app.issues[0].id, "from_helper");
}
