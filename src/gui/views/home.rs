//! Advanced mode Home view-model builder and shared formatting helpers.

use crate::app::App;
use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::ScanDiff;
use crate::gui::bridge::LogKind;
use crate::gui::{HomeState, LogLine, ModuleCheckItem};
use crate::modules::ModuleStatus;
use crate::modules::devices::PRINT_QUEUE_STUCK;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::time::Duration;

/// Maximum number of log lines projected into the Slint collapsible log drawer.
const MAX_VISIBLE_LOG_LINES: usize = 500;

pub(super) fn selected_for_repair(app: &App) -> usize {
    app.issues.iter().filter(|i| i.will_repair()).count()
}

/// What the repair button says: how many, and whether it only simulates.
pub(super) fn repair_label(dry_run: bool, selected: usize, noun: &str) -> String {
    match (dry_run, selected) {
        (_, 0) => "Repair".to_string(),
        (true, n) => format!("Simulate {}", plural(n, "repair")),
        (false, n) => format!("Repair {}", plural(n, noun)),
    }
}

/// Whether repairing `issue` deletes files.
pub(crate) fn deletes_files(issue: &Issue) -> bool {
    issue.deletes_files
        || issue.reclaimable_bytes.is_some()
        || matches!(
            issue.id.as_str(),
            "sys_clean_winsxs" | "storage_icon_cache_bloated" | PRINT_QUEUE_STUCK
        )
}

pub(super) fn deletes_ticked_files(app: &App) -> bool {
    app.issues
        .iter()
        .any(|i| i.will_repair() && deletes_files(i))
}

pub(super) fn has_scanned(app: &App) -> bool {
    app.scan.duration.is_some() || app.scan.last_timestamp.is_some() || !app.issues.is_empty()
}

pub(crate) fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// `1m 04s` rather than `64.213s`.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

fn with_gap(findings: String, partly: bool) -> String {
    if partly {
        format!("{findings}, partly not checked")
    } else {
        findings
    }
}

/// Classify a scan or repair log line into a semantic tone for monospace display:
/// `0 = default`, `1 = green`, `2 = red`, `3 = amber`.
fn classify_log_tone(line: &str) -> i32 {
    if line.contains("[X]")
        || line.contains("[FAIL]")
        || line.contains("[ERROR]")
        || line.contains("Failed")
        || line.contains("Error:")
        || line.contains("CRITICAL")
    {
        2
    } else if line.contains("[!]")
        || line.contains("[WARN]")
        || line.contains("Warning")
        || line.contains("Skipped")
        || line.contains("Cancelled")
        || line.contains("Simulated")
    {
        3
    } else if line.contains("[OK]")
        || line.contains("Passed")
        || line.contains("Fixed")
        || line.contains("repaired")
        || line.contains("Complete")
    {
        1
    } else {
        0
    }
}

/// Format a compact, calm single-line before/after scan diff plus a semantic
/// badge (`0 = neutral, 1 = green, 2 = amber, 3 = red`) for Easy & Advanced
/// mode headers.
pub(crate) fn format_scan_diff(diff: &ScanDiff) -> (String, String, i32) {
    let summary = format!(
        "Since last scan: {} resolved · {} still open · {} new",
        diff.resolved.len(),
        diff.persisting.len(),
        diff.new.len()
    );
    let delta = diff.health_score_delta();
    let (badge, tone) = if delta > 0 {
        (format!("+{delta} health"), 1)
    } else if delta < 0 {
        (format!("{delta} health"), 3)
    } else if !diff.resolved.is_empty() && diff.new.is_empty() {
        ("Improved".to_string(), 1)
    } else if !diff.new.is_empty() {
        ("New findings".to_string(), 2)
    } else {
        ("Unchanged".to_string(), 0)
    };
    (summary, badge, tone)
}

pub fn build_state(app: &App, log_open: bool, log_kind: LogKind) -> HomeState {
    let open = app.issues.iter().filter(|i| !i.is_fixed).count();
    let selected = selected_for_repair(app);
    let scanned = has_scanned(app);

    let mut state = HomeState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        body_text: "A scan checks system files, updates, network, storage, startup entries and \
                    more. It only reads — nothing is changed until you choose to repair."
            .into(),
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_warn: false,
        progress_line: SharedString::new(),
        cancel_label: SharedString::new(),
        cancel_show_esc: !app.has_active_filters(),
        last_scan_text: SharedString::new(),
        health_text: format!("Health {} / 100", app.scan.health_score).into(),
        has_last_repair: false,
        last_repaired_text: SharedString::new(),
        last_failed_text: SharedString::new(),
        last_simulation_text: SharedString::new(),
        open_count: open as i32,
        selected_count: selected as i32,
        repair_label: repair_label(app.dry_run, selected, "finding").into(),
        dry_run: app.dry_run,
        is_busy: app.is_busy(),
        failed_notices: ModelRc::default(),
        diff_summary: SharedString::new(),
        diff_badge: SharedString::new(),
        diff_tone: 0,
        ai_copied: app.is_ai_copied(),
        show_checks: app.scan.is_scanning || app.issues.is_empty(),
        checks_heading: if app.scan.is_scanning {
            format!(
                "Diagnostic progress ({} modules)",
                app.scan.module_progress_list.len()
            )
            .into()
        } else {
            format!(
                "Diagnostic modules ({})",
                app.scan.module_progress_list.len()
            )
            .into()
        },
        checks: ModelRc::default(),
        log_open,
        log_kind: match log_kind {
            LogKind::Scan => 0,
            LogKind::Repair => 1,
        },
        log_lines: ModelRc::default(),
    };

    if app.scan.is_scanning {
        state.stage = 1;
        state.headline = "Scanning this PC...".into();
        state.headline_tone = 4;
        state.body_text = SharedString::new();
        state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
        state.progress_indeterminate = app.scan.overall_progress == 0;
        let done_modules = app
            .scan
            .module_progress_list
            .iter()
            .filter(|m| m.is_done)
            .count();
        let total_modules = app.scan.module_progress_list.len();
        let mut parts = vec![format!("{}% complete", app.scan.overall_progress)];
        if total_modules > 0 {
            parts.push(format!(
                "{done_modules} of {total_modules} modules finished"
            ));
        }
        if let Some(elapsed) = app.scan_elapsed() {
            parts.push(format!("running for {}", format_duration(elapsed)));
        }
        state.progress_line = parts.join(" · ").into();
        state.cancel_label = "Cancel scan".into();
    } else if app.repair.is_fixing {
        state.stage = 2;
        state.headline = if app.dry_run {
            "Simulating repairs...".into()
        } else {
            "Repairing...".into()
        };
        state.headline_tone = if app.repair.failed_count > 0 { 2 } else { 4 };
        state.body_text = SharedString::new();
        let done = app.repair.fixed_count + app.repair.failed_count;
        state.progress_fraction = app.repair_fraction();
        state.progress_indeterminate = state.progress_fraction <= 0.0;
        state.progress_warn = app.repair.failed_count > 0;
        let mut line = format!("{done} of {} done", app.repair.total_to_fix);
        if !app.repair.current_fix_title.is_empty() {
            line.push_str(&format!(" · now: {}", app.repair.current_fix_title));
        }
        if let Some(percent) = app.repair.step_percent {
            line.push_str(&format!(" · {percent:.0}%"));
        }
        if let Some(elapsed) = app.repair_step_elapsed() {
            line.push_str(&format!(" · running for {}", format_duration(elapsed)));
        }
        state.progress_line = line.into();
        state.cancel_label = "Cancel repair".into();
    } else if scanned {
        state.stage = 3;
        if open == 0 {
            state.headline = "No open findings".into();
            state.headline_tone = 1;
            state.body_text = SharedString::new();
        } else {
            let worst = [Severity::Critical, Severity::Warning, Severity::Info]
                .into_iter()
                .find(|s| app.issues.iter().any(|i| !i.is_fixed && i.severity == *s))
                .unwrap_or(Severity::Info);
            state.headline = format!(
                "{open} open {}",
                if open == 1 { "finding" } else { "findings" }
            )
            .into();
            state.headline_tone = match worst {
                Severity::Critical => 3,
                Severity::Warning => 2,
                Severity::Info => 4,
            };
            state.body_text = if app.dry_run {
                "Simulation mode is active — no system changes or restore points will be made."
                    .into()
            } else if app.config.create_vss_before_repair {
                if deletes_ticked_files(app) {
                    "A System Restore point is created before repairs run. Deleted files cannot be recovered."
                        .into()
                } else {
                    "A System Restore point is created automatically before repairs run.".into()
                }
            } else {
                "System Restore points are switched off in Settings.".into()
            };
        }

        state.last_scan_text = match (&app.scan.last_timestamp, app.scan.duration) {
            (Some(ts), Some(dur)) => format!("Last scan: {ts} ({})", format_duration(dur)).into(),
            (Some(ts), None) => format!("Last scan: {ts}").into(),
            (None, Some(dur)) => format!("Last scan took {}", format_duration(dur)).into(),
            (None, None) => SharedString::new(),
        };
        if let Some((repaired, failed)) = app.repair.last_repair {
            state.has_last_repair = true;
            state.last_repaired_text = format!("{repaired} repaired").into();
            if failed > 0 {
                state.last_failed_text = format!("{failed} failed").into();
            }
        }
        if let Some(planned) = app.repair.last_simulation.filter(|_| app.dry_run) {
            state.last_simulation_text = format!("Last simulation: {planned} planned").into();
        }
        if let Some(ref diff) = app.scan.last_diff {
            let (summary, badge, tone) = format_scan_diff(diff);
            state.diff_summary = summary.into();
            state.diff_badge = badge.into();
            state.diff_tone = tone;
        }
    }

    if !app.scan.is_scanning {
        let notices: Vec<SharedString> = app
            .module_statuses
            .iter()
            .filter_map(|(_, name, _, status)| match status {
                ModuleStatus::Failed(reason) => {
                    Some(format!("{name} could not be checked: {reason}").into())
                }
                _ => None,
            })
            .collect();
        state.failed_notices = ModelRc::from(Rc::new(VecModel::from(notices)));
    }

    // Build per-module progress / status rows.
    let checks: Vec<ModuleCheckItem> = app
        .scan
        .module_progress_list
        .iter()
        .map(|module| {
            let status = app
                .module_statuses
                .iter()
                .find(|(id, ..)| *id == module.id)
                .map(|(.., status)| status);
            let partly = app
                .scan
                .not_checked
                .iter()
                .any(|n| n.module_id == module.id);
            let (status_text, status_tone) = if app.scan.is_scanning {
                if let Some(ref err) = module.failure {
                    (format!("Error: {err}"), 3)
                } else if module.is_done {
                    match status {
                        Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                        Some(ModuleStatus::Passed) => ("Done".to_string(), 1),
                        Some(ModuleStatus::Warning(n)) => {
                            (with_gap(plural(*n, "warning"), partly), 2)
                        }
                        Some(ModuleStatus::Critical(n)) => {
                            (with_gap(plural(*n, "critical"), partly), 3)
                        }
                        Some(ModuleStatus::Failed(err)) => (format!("Error: {err}"), 3),
                        _ => ("Done".to_string(), 1),
                    }
                } else if !module.step.is_empty() || module.percent > 0 {
                    (format!("Running ({}%)", module.percent), 4)
                } else {
                    ("Pending".to_string(), 0)
                }
            } else {
                match status {
                    Some(ModuleStatus::Passed) if partly => ("Partly checked".to_string(), 2),
                    Some(ModuleStatus::Passed) => ("Passed".to_string(), 1),
                    Some(ModuleStatus::Warning(n)) => (with_gap(plural(*n, "warning"), partly), 2),
                    Some(ModuleStatus::Critical(n)) => {
                        (with_gap(plural(*n, "critical finding"), partly), 3)
                    }
                    Some(ModuleStatus::Failed(err)) => (format!("Failed: {err}"), 3),
                    Some(ModuleStatus::Scanning) => ("Running".to_string(), 4),
                    Some(ModuleStatus::Idle) | None => {
                        if scanned {
                            ("Skipped".to_string(), 0)
                        } else {
                            ("Pending".to_string(), 0)
                        }
                    }
                }
            };

            let elapsed_text = if app.scan.is_scanning {
                module
                    .step_elapsed()
                    .filter(|e| *e >= Duration::from_secs(3))
                    .map(|e| format!("({})", format_duration(e)))
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let has_failure = if app.scan.is_scanning {
                module.failure.is_some() || matches!(status, Some(ModuleStatus::Failed(_)))
            } else {
                matches!(status, Some(ModuleStatus::Failed(_)))
            };

            let step_text = if app.scan.is_scanning {
                if let Some(ref err) = module.failure {
                    err.clone()
                } else if !module.step.is_empty() {
                    module.step.clone()
                } else if module.is_done {
                    "Finished".to_string()
                } else {
                    "Waiting in queue".to_string()
                }
            } else {
                match status {
                    Some(ModuleStatus::Failed(err)) => err.clone(),
                    _ => String::new(),
                }
            };

            let is_done = if app.scan.is_scanning {
                module.is_done
            } else {
                !matches!(
                    status,
                    Some(ModuleStatus::Idle | ModuleStatus::Scanning) | None
                )
            };

            let percent = if app.scan.is_scanning {
                if module.is_done && !has_failure {
                    1.0
                } else {
                    f32::from(module.percent) / 100.0
                }
            } else if matches!(
                status,
                Some(ModuleStatus::Passed | ModuleStatus::Warning(_) | ModuleStatus::Critical(_))
            ) {
                1.0
            } else {
                0.0
            };

            ModuleCheckItem {
                id: module.id.clone().into(),
                name: module.name.clone().into(),
                percent,
                is_done,
                has_failure,
                step_text: step_text.into(),
                elapsed_text: elapsed_text.into(),
                status_text: status_text.into(),
                status_tone,
            }
        })
        .collect();
    state.checks = ModelRc::from(Rc::new(VecModel::from(checks)));

    // Always project active log lines so the header card's `Logs (N)` counter
    // stays live even when the collapsible log drawer is closed.
    let source = match log_kind {
        LogKind::Scan => &app.scan.log_messages,
        LogKind::Repair => &app.repair.console_lines,
    };
    let skip = source.len().saturating_sub(MAX_VISIBLE_LOG_LINES);
    let lines: Vec<LogLine> = source
        .iter()
        .skip(skip)
        .map(|line| LogLine {
            text: line.clone().into(),
            tone: classify_log_tone(line),
        })
        .collect();
    state.log_lines = ModelRc::from(Rc::new(VecModel::from(lines)));

    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{RiskScore, Severity};
    use slint::Model;

    fn sample_issue(id: &str, severity: Severity, selected: bool) -> Issue {
        let mut issue = Issue::new(
            id,
            "system_integrity",
            format!("Sample {id}"),
            "System Files",
            severity,
            RiskScore::Low,
            "Plain description",
            "DISM /CheckHealth -> Corrupt",
            "Run DISM restore health",
            vec!["Run DISM /Online /Cleanup-Image /RestoreHealth".into()],
        );
        issue.is_selected = selected;
        issue
    }

    #[test]
    fn unscanned_state_shows_checks_and_zero_logs() {
        let app = App::new();
        let state = build_state(&app, false, LogKind::Scan);
        assert_eq!(state.stage, 0);
        assert!(state.show_checks);
        assert!(state.checks.row_count() > 0);
        assert_eq!(state.open_count, 0);
        assert_eq!(state.selected_count, 0);
    }

    #[test]
    fn log_lines_are_populated_even_when_drawer_is_collapsed() {
        let mut app = App::new();
        app.scan.log_messages.clear();
        app.scan
            .log_messages
            .push_back("[OK] System Integrity passed".into());
        app.scan
            .log_messages
            .push_back("[WARN] Windows Update cache needs cleanup".into());
        app.scan
            .log_messages
            .push_back("[X] Failed to query service".into());

        let state = build_state(&app, false, LogKind::Scan);
        assert!(!state.log_open);
        assert_eq!(state.log_lines.row_count(), 3);
        assert_eq!(state.log_lines.row_data(0).unwrap().tone, 1);
        assert_eq!(state.log_lines.row_data(1).unwrap().tone, 3);
        assert_eq!(state.log_lines.row_data(2).unwrap().tone, 2);
    }

    #[test]
    fn result_stage_sets_headline_tone_and_repair_label() {
        let mut app = App::new();
        app.scan.health_score = 62;
        app.scan.last_timestamp = Some("2026-12-12 00:00".into());
        app.scan.duration = Some(Duration::from_secs(74));
        app.issues = vec![
            sample_issue("a", Severity::Critical, true),
            sample_issue("b", Severity::Warning, true),
            sample_issue("c", Severity::Info, false),
        ];

        let state = build_state(&app, false, LogKind::Scan);
        assert_eq!(state.stage, 3);
        assert!(!state.show_checks);
        assert_eq!(state.headline.as_str(), "3 open findings");
        assert_eq!(state.headline_tone, 3); // Critical -> red
        assert_eq!(state.health_text.as_str(), "Health 62 / 100");
        assert_eq!(state.repair_label.as_str(), "Repair 2 findings");
        assert!(state.last_scan_text.contains("1m 14s"));
    }

    #[test]
    fn scanning_stage_projects_per_module_progress() {
        let mut app = App::new();
        app.scan.is_scanning = true;
        app.scan.overall_progress = 42;
        if let Some(first) = app.scan.module_progress_list.get_mut(0) {
            first.is_done = true;
            first.percent = 100;
        }
        if let Some(second) = app.scan.module_progress_list.get_mut(1) {
            second.percent = 55;
            second.step = "Scanning component store".into();
        }
        if let Some(third) = app.scan.module_progress_list.get_mut(2) {
            third.is_done = true;
            third.failure = Some("Access denied".into());
        }

        let state = build_state(&app, false, LogKind::Scan);
        assert_eq!(state.stage, 1);
        assert!(state.show_checks);
        assert_eq!(state.checks.row_data(0).unwrap().status_tone, 1);
        assert_eq!(state.checks.row_data(1).unwrap().status_tone, 4);
        assert!(state.checks.row_data(2).unwrap().has_failure);
        assert_eq!(state.checks.row_data(2).unwrap().status_tone, 3);
    }

    #[test]
    fn idle_home_checks_follow_module_statuses_not_stale_progress_errors() {
        let mut app = App::new();
        app.scan.last_timestamp = Some("2026-12-15 10:00:00".into());
        app.scan.duration = Some(Duration::from_secs(18));
        for status in &mut app.module_statuses {
            status.3 = ModuleStatus::Passed;
        }
        // Inject stale progress rows that contradict the authoritative Passed statuses.
        if let Some(first) = app.scan.module_progress_list.get_mut(0) {
            first.is_done = true;
            first.failure = Some("DISM timed out".into());
            first.step = "Failed - DISM timed out".into();
        }
        if let Some(second) = app.scan.module_progress_list.get_mut(1) {
            second.is_done = true;
            second.step = "Finished - 3 findings".into();
        }
        if let Some(third) = app.scan.module_progress_list.get_mut(2) {
            third.is_done = true;
            third.step = "Cancelled".into();
        }

        let state = build_state(&app, false, LogKind::Scan);
        assert!(state.show_checks);
        for idx in 0..state.checks.row_count() {
            let row = state.checks.row_data(idx).unwrap();
            assert_eq!(row.status_text.as_str(), "Passed");
            assert_eq!(row.status_tone, 1);
            assert!(!row.has_failure, "row {idx} must not show stale failure");
            assert!(
                row.step_text.is_empty(),
                "row {idx} must not show stale step text: {}",
                row.step_text
            );
        }
    }

    #[test]
    #[ignore = "opt-in off-screen visual PNG dump; run with -- --ignored --test-threads=1"]
    fn render_advanced_mode_screenshots() {
        use crate::config::ThemePreference;
        use crate::gui::{MainWindow, bridge};
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, PlatformError, WindowAdapter};
        use slint::{PhysicalSize, Rgb8Pixel};
        use std::cell::RefCell;
        use std::time::Instant;

        thread_local! {
            static LAST_WIN: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
        }
        struct ShotPlatform(Instant);
        impl Platform for ShotPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                let win = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
                win.set_size(PhysicalSize::new(960, 640));
                LAST_WIN.with(|s| *s.borrow_mut() = Some(Rc::clone(&win)));
                Ok(win)
            }
            fn duration_since_start(&self) -> Duration {
                self.0.elapsed()
            }
        }
        let _ = slint::platform::set_platform(Box::new(ShotPlatform(Instant::now())));

        let out_dir = std::env::temp_dir().join("winmedic-advanced-shots");
        std::fs::create_dir_all(&out_dir).expect("create shot dir");

        let save_shot = |name: &str, mut app: App, log_open: bool, w: u32, h: u32| {
            LAST_WIN.with(|s| *s.borrow_mut() = None);
            let win = MainWindow::new().expect("MainWindow");
            let sw = LAST_WIN
                .with(|s| s.borrow().clone())
                .expect("capture window");
            sw.set_size(PhysicalSize::new(w, h));
            let mut ui = bridge::UiState {
                log_open,
                ..Default::default()
            };
            bridge::sync_to_window(&win, &mut app, &mut ui);
            slint::platform::update_timers_and_animations();
            sw.request_redraw();
            let mut buf = vec![Rgb8Pixel::new(0, 0, 0); (w * h) as usize];
            sw.draw_if_needed(|renderer| {
                renderer.render(&mut buf, w as usize);
            });
            let bytes: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
            let path = out_dir.join(format!("{name}.png"));
            let file = std::fs::File::create(&path).expect("create png");
            let mut enc = png::Encoder::new(file, w, h);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header()
                .expect("png header")
                .write_image_data(&bytes)
                .expect("png data");
        };

        let make_rich_app = |theme: ThemePreference| -> App {
            let mut app = App::new();
            app.config.advanced_mode = true;
            app.config.theme = theme;
            app.scan.health_score = 68;
            app.scan.last_timestamp = Some("2026-12-12 00:15".into());
            app.scan.duration = Some(Duration::from_secs(42));
            app.scan
                .log_messages
                .push_back("[OK] Storage health verified (NVMe SMART OK)".into());
            app.scan
                .log_messages
                .push_back("[WARN] Component store contains 1.4 GB superseded packages".into());
            app.scan
                .log_messages
                .push_back("[X] Windows Update service stopped unexpectedly".into());

            let mut crit = Issue::new(
                "wu_service_stopped",
                "windows_updates",
                "Windows Update service is disabled",
                "Windows Update",
                Severity::Critical,
                RiskScore::Medium,
                "The Windows Update service (wuauserv) is disabled, preventing security patches and driver updates.",
                "Service: wuauserv\nStartType: Disabled (4)\nStatus: Stopped\nLastError: 0x80070422",
                "Re-enable wuauserv to Manual startup and start the service.",
                vec![
                    "Set wuauserv start type to Manual".into(),
                    "Start wuauserv and verify BITS dependency".into(),
                ],
            );
            crit.is_selected = true;
            crit.requires_reboot = true;

            let mut warn = Issue::new(
                "sys_clean_winsxs",
                "system_cleaner",
                "Component store has 1.4 GB reclaimable updates",
                "Storage & Cleanup",
                Severity::Warning,
                RiskScore::Low,
                "Superseded Windows update packages can be safely removed to reclaim disk space.",
                "DISM /AnalyzeComponentStore -> Reclaimable: 1.42 GB",
                "Run DISM /StartComponentCleanup.",
                vec!["Run DISM /Online /Cleanup-Image /StartComponentCleanup".into()],
            );
            warn.is_selected = true;
            warn.reclaimable_bytes = Some(1_420_000_000);

            let mut advice = Issue::new(
                "hw_bios_outdated",
                "whea_logger",
                "Firmware update recommended by hardware log",
                "Hardware",
                Severity::Info,
                RiskScore::High,
                "WHEA logged corrected PCIe errors that are often fixed by a motherboard BIOS update.",
                "Event 17: Corrected hardware error (PCI Express Root Port)",
                "Check your motherboard vendor website for a BIOS update.",
                vec!["By hand: Download the latest BIOS from your manufacturer".into()],
            );
            advice.advice_only = true;
            advice.is_selected = false;

            let mut fixed = Issue::new(
                "net_dns_flush",
                "network",
                "Stale DNS resolver cache entries",
                "Network",
                Severity::Info,
                RiskScore::Low,
                "DNS cache contained expired records.",
                "ipconfig /flushdns -> Successfully flushed",
                "Flush DNS cache.",
                vec!["Run ipconfig /flushdns".into()],
            );
            fixed.is_fixed = true;
            fixed.is_selected = false;

            app.issues = vec![crit, warn, advice, fixed];
            app
        };

        save_shot(
            "dark_960x640",
            make_rich_app(ThemePreference::Dark),
            false,
            960,
            640,
        );
        save_shot(
            "light_960x640",
            make_rich_app(ThemePreference::Light),
            false,
            960,
            640,
        );
        save_shot(
            "dark_960x640_logs",
            make_rich_app(ThemePreference::Dark),
            true,
            960,
            640,
        );
        save_shot(
            "dark_1280x820",
            make_rich_app(ThemePreference::Dark),
            true,
            1280,
            820,
        );
        save_shot(
            "light_1280x820",
            make_rich_app(ThemePreference::Light),
            false,
            1280,
            820,
        );

        // Active scanning state
        let mut scan_app = App::new();
        scan_app.config.advanced_mode = true;
        scan_app.config.theme = ThemePreference::Dark;
        scan_app.scan.is_scanning = true;
        scan_app.scan.overall_progress = 58;
        for (i, m) in scan_app.scan.module_progress_list.iter_mut().enumerate() {
            if i < 4 {
                m.is_done = true;
                m.percent = 100;
            } else if i < 6 {
                m.percent = 65;
                m.step = "Inspecting Windows system components...".into();
            } else if i == 6 {
                m.is_done = true;
                m.failure = Some("Service unavailable".into());
            }
        }
        save_shot("dark_960x640_scanning", scan_app, false, 960, 640);
    }
}
