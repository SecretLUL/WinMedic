use super::*;
use crate::app::MAX_LOG_LINES;
use crate::engine::issue::RiskScore;
use crate::engine::scan_diff::ScanSnapshot;
use crate::utils::test_tmp::TempDir;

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

#[test]
fn restart_pending_carry_over_and_settle_after_restart() {
    // Restart pending triggers for Windows' reboot finding and reboot-pending repairs only.
    let mut app = App::new();
    app.issues = vec![finding("dns")];
    assert!(!app.restart_pending());
    app.issues.push(finding(REBOOT_PENDING));
    assert!(app.restart_pending());
    app.issues = vec![finding("chkdsk")];
    app.issues[0].is_reboot_pending = true;
    assert!(app.restart_pending());

    // Only open findings hand their selection tick to the next scan (#261).
    let mut left_out = finding("dns");
    left_out.is_selected = false;
    let mut emptied = finding("sys_clean_recycle_bin");
    emptied.is_selected = true;
    emptied.is_fixed = true;
    let mut settled = finding("storage_dirty_bit");
    settled.is_selected = false;
    settled.is_fixed = true;

    let mut bin_again = finding("sys_clean_recycle_bin");
    bin_again.is_selected = false;
    let mut fresh = vec![finding("dns"), bin_again, finding("storage_dirty_bit")];
    carry_over(&mut fresh, &[left_out, emptied, settled]);
    assert!(!fresh[0].is_selected && !fresh[1].is_selected && fresh[2].is_selected);

    // settle_after_restart marks waiting repairs and REBOOT_PENDING fixed, leaving others open.
    let mut issues = vec![finding("chkdsk"), finding(REBOOT_PENDING), finding("dns")];
    issues[0].is_reboot_pending = true;
    settle_after_restart(&mut issues);
    assert!(issues[0].is_fixed && !issues[0].is_reboot_pending);
    assert!(issues[1].is_fixed && !issues[2].is_fixed);
    assert!(!issues.iter().any(waits_for_restart));
}

#[test]
fn background_scan_keeps_reboot_pending_and_clears_stale_diff() {
    let mut app = App::new();
    app.issues = vec![finding("pagefile_disabled"), finding("storage_dirty_bit")];
    for issue in &mut app.issues {
        issue.is_reboot_pending = true;
        issue.is_selected = false;
    }
    let prev = ScanSnapshot::from_issues_at(&[finding("old")], 70, "2026-10-10 10:00:00");
    let curr = ScanSnapshot::from_issues_at(&[finding("keep")], 80, "2026-10-10 11:00:00");
    app.scan.last_diff = Some(ScanDiff::compute(&prev, &curr));

    let mut incoming = ScanState::new(
        0,
        vec![finding("storage_dirty_bit"), finding("dns")],
        Vec::new(),
        None,
    );
    incoming.timestamp = "2026-10-10 12:00:00".to_string();
    app.take_in_background_scan(incoming);

    let ids: Vec<&str> = app.issues.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["storage_dirty_bit", "dns", "pagefile_disabled"]);
    assert_eq!(app.repairs_waiting_for_restart(), 2);
    assert!(!app.issues[0].is_selected);
    assert_eq!(app.scan.last_diff, None);
}

#[test]
fn post_restart_settling_of_overdue_restart_variants() {
    // 1. Advice-only overdue restart and Windows' own reboot finding both settle after restart (#159).
    let advice = restart_overdue(Severity::Info).with_advice_only();
    let windows = crate::modules::windows_updates::reboot_pending_finding("windows_updates", "e");
    assert!(still_open(saved_before_a_restart(vec![advice, windows])).is_empty());

    // 2. Legacy 0.8.0 repaired overdue restart migrates to advice on load and settles after restart.
    let dir = TempDir::new("state_overdue_0_8_0");
    let path = dir.join("scan.json");
    let mut old = restart_overdue(Severity::Info).with_requires_reboot(true);
    old.is_reboot_pending = true;
    old.is_selected = false;
    ScanState::new(90, vec![old], Vec::new(), None)
        .save_to(&path)
        .unwrap();
    let loaded = ScanState::load_from(&path).unwrap();
    assert!(loaded.issues[0].advice_only && !loaded.issues[0].is_reboot_pending);
    assert!(still_open(saved_before_a_restart(loaded.issues)).is_empty());

    // 3. Fast Startup warning stays open until the next scan verifies a real restart.
    let mut fast = restart_overdue(Severity::Warning).with_requires_reboot(true);
    fast.is_selected = false;
    assert_eq!(
        still_open(saved_before_a_restart(vec![fast])),
        [RESTART_OVERDUE]
    );
}

#[test]
fn time_left_report_export_log_eviction_and_tab_wrap() {
    let min = |m: u64| Duration::from_secs(m * 60);
    for (elapsed, pct, expected) in [
        (min(3), 30.0, Some(min(7))),
        (min(4), 80.0, Some(min(1))),
        (min(9), 100.0, Some(Duration::ZERO)),
        (min(2), 0.5, None),
        (min(30), 10.0, None),
    ] {
        assert_eq!(time_left(elapsed, pct), expected);
    }

    // Export writes to temp dir in inert default App.
    let mut app = App::new();
    let path = app.export_report().expect("export succeeds");
    assert!(path.starts_with(std::env::temp_dir()) && path.exists());
    assert!(!std::fs::read_to_string(&path).unwrap().is_empty());
    let _ = std::fs::remove_file(path);

    // Scan log evicts oldest entries past MAX_LOG_LINES.
    app.scan.log_messages.clear();
    for i in 0..(MAX_LOG_LINES + 100) {
        app.push_scan_log(format!("Log line {i}"));
    }
    assert_eq!(app.scan.log_messages.len(), MAX_LOG_LINES);
    assert_eq!(
        app.scan.log_messages.front().map(String::as_str),
        Some("Log line 100")
    );
    assert_eq!(
        app.scan.log_messages.back().map(String::as_str),
        Some(format!("Log line {}", MAX_LOG_LINES + 99).as_str())
    );

    // Tab navigation wraps cleanly.
    app.active_tab = 0;
    app.prev_tab();
    assert_eq!(app.active_tab, TAB_COUNT - 1);
    app.next_tab();
    assert_eq!(app.active_tab, 0);
}

#[test]
fn mutation_guards_block_conflicting_actions_and_sync_without_runtime_is_safe() {
    // 1. is_restoring blocks scan, repair, archive, reboot, export, and immediate quit.
    let mut app = App::new();
    let mut reboot_issue = finding("chkdsk");
    reboot_issue.is_reboot_pending = true;
    app.issues = vec![finding("dns"), reboot_issue];
    app.safety.is_restoring = true;
    assert!(app.is_busy() && app.is_mutating());
    app.start_scan();
    app.start_repairs();
    app.archive_issue(0);
    app.show_reboot_notice();
    assert!(!app.scan.is_scanning && !app.repair.is_fixing);
    assert_eq!(app.issues.len(), 2);
    assert!(app.pending_confirm.is_none());
    assert!(app.export_report().is_err());
    app.request_quit();
    assert!(!app.should_quit && app.quit_when_repairs_end);

    // 2. is_updating blocks reboot and immediate quit.
    let mut app = App::new();
    let mut reboot_issue = finding("chkdsk");
    reboot_issue.is_reboot_pending = true;
    app.issues = vec![reboot_issue];
    app.is_updating = true;
    assert!(app.is_mutating());
    app.show_reboot_notice();
    assert!(app.pending_confirm.is_none());
    app.request_quit();
    assert!(!app.should_quit && app.quit_when_repairs_end);

    // 3. Calling async starters outside a tokio runtime never panics.
    let mut app = App::new();
    app.issues = vec![finding("dns")];
    app.start_scan();
    app.start_repairs();
    app.pending_confirm = Some(ConfirmRequest::Rollback {
        description: "b1".to_string(),
        key_path: r"HKCU\Test".to_string(),
        file_path: r"C:\b1.reg".to_string(),
    });
    app.confirm_pending_action();
    assert!(!app.scan.is_scanning && !app.repair.is_fixing && !app.safety.is_restoring);
}

#[tokio::test]
async fn opening_settings_is_inert_and_external_scan_poll_respects_guards() {
    // Opening Settings on default App spawns no PowerShell and loads empty lists.
    let mut app = App::new();
    app.goto_tab(TAB_SETTINGS);
    for _ in 0..20 {
        app.process_background_events();
        if !app.safety.restore_points_loading {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!app.safety.restore_points_loading);
    assert!(app.safety.vss_restore_points.is_empty() && app.safety.backup_records.is_empty());

    // External scan poll respects helper_enabled, open confirm modal, and monotonic timestamps.
    let mut app = App::new();
    app.system_actions.persist_scan_state = true;
    app.config.helper_enabled = false;
    app.poll_external_scan_updates();
    assert!(!app.scan.external_poll_in_flight);

    app.config.helper_enabled = true;
    app.pending_confirm = Some(ConfirmRequest::Remove);
    app.poll_external_scan_updates();
    assert!(!app.scan.external_poll_in_flight);

    app.issues = vec![finding("keep_me")];
    app.scan.last_timestamp = Some("2026-10-10 12:00:00".into());
    let send_external = |app: &mut App, id: &str, ts: &str| {
        let mut incoming = ScanState::new(50, vec![finding(id)], Vec::new(), None);
        incoming.timestamp = ts.into();
        app.bg_tx
            .send(BackgroundEvent::ExternalScanChecked {
                stamp: None,
                state: Some(incoming),
            })
            .unwrap();
        app.process_background_events();
    };
    send_external(&mut app, "external", "2026-10-10 13:00:00");
    assert_eq!(app.issues[0].id, "keep_me");

    app.pending_confirm = None;
    send_external(&mut app, "stale", "2026-10-10 11:00:00");
    assert_eq!(app.issues[0].id, "keep_me");
}
