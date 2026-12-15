//! Easy mode view-model builder: projects [`crate::app::App`] into [`EasyState`]
//! for the centered Windows 11 Fluent Easy Mode experience.

use super::home::{
    deletes_ticked_files, format_duration, format_scan_diff, has_scanned, plural, repair_label,
    selected_for_repair,
};
use crate::app::App;
use crate::app::state::{ModuleScanProgress, waits_for_restart};
use crate::engine::issue::Severity;
use crate::gui::EasyState;
use crate::modules::ModuleStatus;
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::time::Duration;

/// How long a scan or a single repair step runs before showing a Patience Card.
const PATIENCE: Duration = Duration::from_secs(30);

/// When the repair Patience Card starts estimating remaining or elapsed minutes.
const TIMED: Duration = Duration::from_secs(2 * 60);

/// Whether Easy mode's page is the restart prompt itself: after a scan or a
/// repair, with a restart all that is left, for repairs or for Windows' own
/// updates. The top restart banner stays hidden then so the window does not
/// ask twice.
pub(crate) fn asks_for_restart(app: &App) -> bool {
    !app.config.advanced_mode
        && !app.scan.is_scanning
        && !app.repair.is_fixing
        && has_scanned(app)
        && app.restart_pending()
        && app
            .issues
            .iter()
            .all(|i| i.is_fixed || waits_for_restart(i))
}

/// Live current-module label while a scan is running.
fn active_scan_label(app: &App) -> String {
    let total = app.scan.module_progress_list.len();
    let running: Vec<&ModuleScanProgress> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|module| !module.is_done)
        .collect();
    let done = total.saturating_sub(running.len());

    match running.as_slice() {
        [] if total > 0 => "Finishing checks...".to_string(),
        [] => "Starting diagnostic checks...".to_string(),
        [only] if !only.step.is_empty() => {
            if only.step.starts_with("Checking ") {
                format!("{} — {}", only.name, only.step)
            } else {
                format!("Checking {} — {}", only.name, only.step)
            }
        }
        [only] => format!("Checking {}...", only.name),
        [first, second] => format!(
            "Checking {} and {} ({done} of {total} done)",
            first.name, second.name
        ),
        many => {
            let active = many
                .iter()
                .find(|module| !module.step.is_empty() || module.percent > 0)
                .copied()
                .unwrap_or(many[0]);
            format!("Checking {} ({done} of {total} done)", active.name)
        }
    }
}

/// Which checks the scan is still waiting for, shown inside the Patience Card.
fn still_checking(app: &App) -> Option<String> {
    let running: Vec<&str> = app
        .scan
        .module_progress_list
        .iter()
        .filter(|module| !module.is_done)
        .map(|module| module.name.as_str())
        .collect();
    match running[..] {
        [] => None,
        [one] => Some(format!("Still running: {one}.")),
        [one, other] => Some(format!("Still running: {one} and {other}.")),
        _ => Some(format!("Still running: {} checks.", running.len())),
    }
}

/// Live current-step label while repairs (or a simulation) are running.
fn active_repair_label(app: &App) -> String {
    if !app.repair.current_fix_title.is_empty() {
        if let Some(percent) = app.repair.step_percent {
            format!("Now: {} ({percent:.0}%)", app.repair.current_fix_title)
        } else {
            format!("Now: {}", app.repair.current_fix_title)
        }
    } else if app.dry_run {
        "Preparing simulation...".to_string()
    } else if app.config.create_vss_before_repair
        && app.repair.fixed_count == 0
        && app.repair.failed_count == 0
    {
        "Creating a Windows restore point...".to_string()
    } else {
        "Preparing next repair step...".to_string()
    }
}

/// How long the running repair step still takes, or has taken; nothing before [`TIMED`].
fn patience_time(app: &App, elapsed: Duration) -> Option<String> {
    if elapsed < TIMED {
        return None;
    }
    Some(match app.repair_step_remaining() {
        Some(left) if left < Duration::from_secs(60) => {
            "Less than a minute left for this step.".to_string()
        }
        Some(left) => match (left.as_secs_f64() / 60.0).round() as usize {
            1 => "About a minute left for this step.".to_string(),
            minutes => format!("About {minutes} minutes left for this step."),
        },
        None => format!(
            "Running for {}.",
            plural(elapsed.as_secs() as usize / 60, "minute")
        ),
    })
}

pub fn build_state(app: &App) -> EasyState {
    let mut state = EasyState {
        stage: 0,
        headline: "This PC has not been checked yet".into(),
        headline_tone: 0,
        subtitle:
            "Run a quick check to find common Windows, update, network, and storage problems."
                .into(),
        health_score: i32::from(app.scan.health_score),
        has_health: false,
        progress_fraction: 0.0,
        progress_indeterminate: false,
        progress_status: SharedString::new(),
        progress_note: SharedString::new(),
        show_reassurance: false,
        reassurance_title: SharedString::new(),
        reassurance_detail: SharedString::new(),
        show_forecast: false,
        forecast_lines: ModelRc::default(),
        pace_text: SharedString::new(),
        can_repair: false,
        repair_label: SharedString::new(),
        scan_is_primary: true,
        is_busy: app.is_busy(),
        can_restart: !app.is_busy() && !app.is_updating,
        dry_run: app.dry_run,
        safety_note: "Read-only scan — nothing is changed or deleted until you choose to repair."
            .into(),
        failed_repairs_text: SharedString::new(),
        left_alone_text: SharedString::new(),
        failed_checks_text: SharedString::new(),
        show_advanced_link: false,
        diff_summary: SharedString::new(),
        diff_badge: SharedString::new(),
        diff_tone: 0,
        show_copy_for_ai: false,
        ai_copied: app.is_ai_copied(),
    };

    let mut more = false;

    if app.scan.is_scanning {
        state.stage = 1;
        state.headline = "Checking your PC...".into();
        state.subtitle =
            "This takes a minute or two. Scanning only reads and changes nothing.".into();
        state.safety_note = SharedString::new();
        state.progress_fraction = f32::from(app.scan.overall_progress) / 100.0;
        state.progress_indeterminate = app.scan.overall_progress == 0;
        state.progress_note = active_scan_label(app).into();

        let mut status = format!("{}%", app.scan.overall_progress);
        if let Some(elapsed) = app.scan_elapsed() {
            status.push_str(&format!(" · {}", format_duration(elapsed)));
            if elapsed >= PATIENCE {
                state.show_reassurance = true;
                state.reassurance_title =
                    "All good, WinMedic is still checking. Windows tools like DISM and SFC take the longest."
                        .into();
                if let Some(detail) = still_checking(app) {
                    state.reassurance_detail = detail.into();
                }
            }
        }
        state.progress_status = status.into();
    } else if app.repair.is_fixing {
        state.stage = 2;
        state.headline = if app.dry_run {
            "Simulating the repair...".into()
        } else {
            "Repairing your PC...".into()
        };
        state.subtitle = if app.dry_run {
            "Simulation mode — checking what would run without changing your PC.".into()
        } else {
            "Please keep WinMedic open until repairs finish.".into()
        };
        let done = app.repair.fixed_count + app.repair.failed_count;
        state.progress_fraction = app.repair_fraction();
        state.progress_indeterminate = state.progress_fraction <= 0.0;
        state.progress_note = active_repair_label(app).into();

        let mut status = format!("{done} of {} done", app.repair.total_to_fix);
        if let Some(elapsed) = app.repair_step_elapsed() {
            if elapsed >= Duration::from_secs(3) {
                status.push_str(&format!(" · {}", format_duration(elapsed)));
            }
            if elapsed >= PATIENCE {
                state.show_reassurance = true;
                state.reassurance_title =
                    "Don't worry, everything is fine. Windows repair tools like DISM and SFC can take several minutes."
                        .into();
                if let Some(detail) = patience_time(app, elapsed) {
                    state.reassurance_detail = detail.into();
                }
            }
        }
        state.progress_status = status.into();

        state.safety_note = if app.dry_run {
            "Simulation mode: no files, settings, or restore points are modified.".into()
        } else if app.config.create_vss_before_repair {
            "Protected: a Windows restore point and automatic registry backups let you undo system changes."
                .into()
        } else {
            "Automatic registry backups are saved before changes. Restore points are turned off in Settings."
                .into()
        };
    } else if asks_for_restart(app) {
        state.stage = 4;
        state.headline = "Almost done".into();
        state.headline_tone = 2;
        let waiting = app.repairs_waiting_for_restart();
        state.subtitle = if waiting > 0 {
            format!(
                "Restart Windows to finish {} and apply changes cleanly.",
                plural(waiting, "repair")
            )
            .into()
        } else {
            "Windows is waiting for a restart to finish its updates.".into()
        };
        state.safety_note =
            "Save any open work first. WinMedic asks for confirmation before restarting Windows."
                .into();
        state.scan_is_primary = false;
    } else if has_scanned(app) {
        state.stage = 3;
        state.has_health = true;
        state.safety_note = SharedString::new();
        if let Some(ref diff) = app.scan.last_diff {
            let (summary, badge, tone) = format_scan_diff(diff);
            state.diff_summary = summary.into();
            state.diff_badge = badge.into();
            state.diff_tone = tone;
        }

        let open: Vec<Severity> = app
            .issues
            .iter()
            .filter(|i| !i.is_fixed && !i.is_reboot_pending)
            .map(|i| i.severity)
            .collect();
        let problems = open.len();
        let to_repair = selected_for_repair(app);

        // A repair that found nothing to remove fixed nothing (#228).
        let repaired_issues = app
            .issues
            .iter()
            .filter(|i| i.is_fixed && i.nothing_to_remove.is_none())
            .count();

        if problems == 0 {
            state.headline_tone = 1;
            state.scan_is_primary = true;

            if repaired_issues > 0 {
                state.headline = "All problems are fixed".into();
                state.subtitle = format!(
                    "{} repaired successfully. Your PC is in good shape.",
                    plural(repaired_issues, "problem")
                )
                .into();
                state.safety_note = if !app.dry_run && app.config.create_vss_before_repair {
                    "Need to undo a change later? Open Settings → Undo changes to restore backups or restore points."
                        .into()
                } else {
                    "Registry backups are available in Settings → Undo changes if you ever need to roll back."
                        .into()
                };
            } else {
                state.headline = "Your PC is in good shape".into();
                state.subtitle = match app.scan.duration {
                    Some(dur) => format!(
                        "No problems were found in the latest scan ({}).",
                        format_duration(dur)
                    )
                    .into(),
                    None => "No problems were found across your Windows checks.".into(),
                };
                state.safety_note =
                    "Everything checked out cleanly. You can run a fresh scan anytime.".into();
            }
        } else {
            let worst = [Severity::Critical, Severity::Warning, Severity::Info]
                .into_iter()
                .find(|s| open.contains(s))
                .unwrap_or(Severity::Info);
            state.headline = format!("{} found", plural(problems, "problem")).into();
            state.headline_tone = match worst {
                Severity::Critical => 3,
                Severity::Warning => 2,
                Severity::Info => 4,
            };
            state.subtitle = if repaired_issues > 0 {
                format!(
                    "{} repaired earlier · {} still open.",
                    plural(repaired_issues, "problem"),
                    plural(problems, "problem")
                )
                .into()
            } else if to_repair > 0 {
                if app.dry_run {
                    "Simulation mode is on. Review what would run below.".into()
                } else {
                    "WinMedic can fix the recommended issues automatically.".into()
                }
            } else {
                "None of these are repaired automatically.".into()
            };
            state.can_repair = to_repair > 0;
            state.scan_is_primary = to_repair == 0;
            state.show_copy_for_ai = true;
            more = true;

            if to_repair > 0 {
                state.repair_label = repair_label(app.dry_run, to_repair, "problem").into();
                let preview = app.repair_preview();
                let mut lines: Vec<SharedString> = Vec::new();
                if let Some(space) = preview.space_line() {
                    lines.push(space.into());
                }
                for benefit in &preview.benefits {
                    lines.push(benefit.text().into());
                }
                if preview.health_after > app.scan.health_score {
                    lines.push(
                        format!("Health goes up to about {} / 100", preview.health_after).into(),
                    );
                }
                state.show_forecast = !lines.is_empty();
                state.forecast_lines = ModelRc::from(Rc::new(VecModel::from(lines)));
                if !app.dry_run {
                    state.pace_text = preview.pace.text().into();
                }

                let mut note = Vec::new();
                if app.dry_run {
                    note.push("A simulation changes nothing and creates no restore point.");
                } else {
                    if app.config.create_vss_before_repair {
                        note.push(
                            "A restore point is created first. It can undo changes to system files, settings and programs.",
                        );
                        if deletes_ticked_files(app) {
                            note.push("Deleted files do not come back.");
                        }
                    } else {
                        note.push("Restore points are switched off in Settings.");
                    }
                    if preview.needs_restart {
                        note.push("Windows needs a restart afterwards.");
                    }
                }
                state.safety_note = note.join(" ").into();
            } else {
                state.safety_note =
                    "Review details in Advanced mode to inspect each finding and choose what to do."
                        .into();
            }

            let failed = app
                .issues
                .iter()
                .filter(|i| !i.is_fixed && i.fix_error.is_some())
                .count();
            if failed > 0 {
                state.failed_repairs_text =
                    format!("{} did not work.", plural(failed, "repair")).into();
            }
            let left_alone = problems - to_repair;
            if left_alone > 0 {
                state.left_alone_text = format!(
                    "{left_alone} more {} your decision.",
                    if left_alone == 1 { "needs" } else { "need" }
                )
                .into();
            }
        }
    }

    if !app.scan.is_scanning {
        let failed_checks: Vec<&str> = app
            .module_statuses
            .iter()
            .filter(|(.., status)| matches!(status, ModuleStatus::Failed(_)))
            .map(|(_, name, ..)| name.as_str())
            .collect();
        if !failed_checks.is_empty() {
            state.failed_checks_text =
                format!("Could not check {}.", failed_checks.join(", ")).into();
            more = true;
        }
    }
    state.show_advanced_link = more;

    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore};
    use slint::Model;
    use std::time::Instant;

    fn sample_issue(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "system_files",
            id,
            "System Files",
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    #[test]
    fn unscanned_stage_has_calm_read_only_copy() {
        let app = App::new();
        let state = build_state(&app);
        assert_eq!(state.stage, 0);
        assert!(!state.has_health);
        assert!(state.scan_is_primary);
        assert!(!state.can_repair);
        assert!(state.safety_note.contains("Read-only"));
        assert!(!state.show_advanced_link);
    }

    #[test]
    fn scanning_stage_tracks_active_module_and_patience_card() {
        let mut app = App::new();
        app.scan.is_scanning = true;
        app.scan.overall_progress = 64;
        app.scan.started_at = Some(Instant::now() - Duration::from_secs(45));
        for module in &mut app.scan.module_progress_list {
            module.is_done = true;
        }
        if let Some(first) = app.scan.module_progress_list.first_mut() {
            first.is_done = false;
            first.step = "Scanning component store".to_string();
        }

        let state = build_state(&app);
        assert_eq!(state.stage, 1);
        assert!(!state.progress_indeterminate);
        assert!((state.progress_fraction - 0.64).abs() < 0.01);
        assert!(state.progress_status.starts_with("64%"));
        assert!(state.progress_note.contains("Scanning component store"));
        assert!(state.show_reassurance);
        assert!(state.reassurance_title.contains("DISM"));
        assert!(state.reassurance_detail.starts_with("Still running:"));
    }

    #[test]
    fn repairing_stage_shows_step_safety_and_patience_estimate() {
        let mut app = App::new();
        app.repair.is_fixing = true;
        app.repair.total_to_fix = 3;
        app.repair.fixed_count = 1;
        app.repair.current_fix_title = "Repair Windows component store".to_string();
        app.repair.step_percent = Some(50.0);
        app.repair.step_since = Some(Instant::now() - Duration::from_secs(180));

        let state = build_state(&app);
        assert_eq!(state.stage, 2);
        assert!(
            state
                .progress_note
                .contains("Repair Windows component store")
        );
        assert!(state.progress_note.contains("50%"));
        assert!(state.progress_status.starts_with("1 of 3 done"));
        assert!(state.safety_note.contains("restore point"));
        assert!(state.show_reassurance);
        assert!(state.reassurance_detail.contains("minutes left"));
    }

    #[test]
    fn result_healthy_and_post_repair_states_are_distinct() {
        let mut healthy = App::new();
        healthy.scan.duration = Some(Duration::from_secs(42));
        healthy.scan.health_score = 100;
        let state = build_state(&healthy);
        assert_eq!(state.stage, 3);
        assert!(state.has_health);
        assert_eq!(state.health_score, 100);
        assert_eq!(state.headline_tone, 1);
        assert_eq!(state.headline.as_str(), "Your PC is in good shape");
        assert!(state.subtitle.contains("42s"));
        assert!(state.scan_is_primary);

        let mut repaired = App::new();
        repaired.scan.duration = Some(Duration::from_secs(30));
        repaired.scan.health_score = 100;
        let mut fixed = sample_issue("storage_temp_bloat", Severity::Warning);
        fixed.is_fixed = true;
        repaired.issues.push(fixed);
        repaired.repair.last_repair = Some((1, 0));
        let state = build_state(&repaired);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline_tone, 1);
        assert_eq!(state.headline.as_str(), "All problems are fixed");
        assert!(state.subtitle.contains("1 problem repaired"));
        assert!(state.safety_note.contains("Undo changes"));
    }

    #[test]
    fn result_with_issues_populates_forecast_pace_and_notices() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(20));
        app.scan.health_score = 65;

        let mut repairable = sample_issue("sys_dism_corrupt", Severity::Critical)
            .with_benefit(RepairBenefit::SystemFiles)
            .with_pace(RepairPace::Long)
            .with_reclaimable_bytes(2 * 1024 * 1024 * 1024)
            .with_requires_reboot(true);
        repairable.is_selected = true;

        let mut manual = sample_issue("manual_issue", Severity::Warning);
        manual.is_selected = false;

        let mut failed = sample_issue("failed_issue", Severity::Warning);
        failed.fix_error = Some("Access denied".to_string());
        failed.is_selected = false;

        app.issues = vec![repairable, manual, failed];

        let state = build_state(&app);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline_tone, 3);
        assert_eq!(state.headline.as_str(), "3 problems found");
        assert!(state.can_repair);
        assert!(!state.scan_is_primary);
        assert!(state.show_forecast);
        assert!(state.forecast_lines.row_count() >= 2);
        assert!(state.pace_text.contains("15 minutes"));
        assert!(state.safety_note.contains("restore point"));
        assert!(state.safety_note.contains("restart"));
        assert_eq!(state.failed_repairs_text.as_str(), "1 repair did not work.");
        assert_eq!(state.left_alone_text.as_str(), "2 more need your decision.");
        assert!(state.show_advanced_link);
    }

    #[test]
    fn restart_stage_takes_precedence_when_only_reboot_remains() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(15));
        let mut reboot_issue =
            sample_issue("sys_dism_corrupt", Severity::Critical).with_requires_reboot(true);
        reboot_issue.is_fixed = true;
        reboot_issue.is_reboot_pending = true;
        app.issues = vec![reboot_issue];

        assert!(asks_for_restart(&app));
        let state = build_state(&app);
        assert_eq!(state.stage, 4);
        assert_eq!(state.headline.as_str(), "Almost done");
        assert_eq!(state.headline_tone, 2);
        assert!(state.can_restart);
        assert!(!state.scan_is_primary);
        assert!(state.subtitle.contains("Restart Windows"));
    }

    #[test]
    fn result_manual_only_and_dry_run_states_project_cleanly() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(12));
        app.scan.health_score = 75;
        let advice = sample_issue("storage_smart_warning", Severity::Warning).with_advice_only();
        app.issues = vec![advice];

        let state = build_state(&app);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline_tone, 2);
        assert!(!state.can_repair);
        assert!(state.scan_is_primary);
        assert!(state.show_advanced_link);
        assert!(!state.show_forecast);
        assert_eq!(
            state.left_alone_text.as_str(),
            "1 more needs your decision."
        );

        let mut sim = App::new();
        sim.dry_run = true;
        sim.scan.duration = Some(Duration::from_secs(10));
        sim.scan.health_score = 85;
        sim.issues = vec![sample_issue("storage_temp_bloat", Severity::Warning)];
        let sim_state = build_state(&sim);
        assert!(sim_state.dry_run);
        assert!(sim_state.can_repair);
        assert!(sim_state.repair_label.starts_with("Simulate"));
        assert!(sim_state.pace_text.is_empty());
        assert!(sim_state.safety_note.contains("simulation"));
    }

    #[tokio::test]
    async fn nothing_to_remove_repair_does_not_claim_all_problems_fixed() {
        use crate::engine::runner::RepairEvent;
        use crate::modules::Repaired;
        use tokio::sync::mpsc::channel;

        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(18));
        app.issues = vec![sample_issue("sys_clean_winsxs", Severity::Warning)];

        let (tx, rx) = channel::<RepairEvent>(8);
        app.repair.event_rx = Some(rx);
        app.repair.is_fixing = true;
        tx.send(RepairEvent::FixFinished {
            issue_id: "sys_clean_winsxs".to_string(),
            result: Ok(Repaired::NothingToRemove(
                "DISM still reports 2 reclaimable package(s).".to_string(),
            )),
        })
        .await
        .unwrap();
        tx.send(RepairEvent::AllRepairsCompleted {
            fixed_count: 1,
            failed_count: 0,
        })
        .await
        .unwrap();
        app.process_background_events();

        // Even though `last_repair` counts the settled run as (1, 0), Easy mode
        // must not claim "All problems are fixed" when nothing was removed (#228).
        assert_eq!(app.repair.last_repair, Some((1, 0)));
        let state = build_state(&app);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline.as_str(), "Your PC is in good shape");
        assert!(
            !state.subtitle.contains("repaired successfully"),
            "subtitle must not claim a problem was repaired: {}",
            state.subtitle
        );

        // With one NothingToRemove issue and one open issue, Easy mode must not
        // claim "1 problem repaired earlier".
        app.issues
            .push(sample_issue("net_dns_failure", Severity::Warning));
        let partial = build_state(&app);
        assert_eq!(partial.headline.as_str(), "1 problem found");
        assert!(
            !partial.subtitle.contains("repaired earlier"),
            "subtitle must not count NothingToRemove as repaired earlier: {}",
            partial.subtitle
        );
    }

    #[test]
    fn clean_scan_after_earlier_repair_does_not_claim_all_problems_fixed() {
        let mut app = App::new();
        app.scan.duration = Some(Duration::from_secs(20));
        app.scan.health_score = 100;
        app.issues.clear();
        // Even if a stale last_repair were still set, Easy mode with zero fixed
        // issues in the current scan must report a healthy scan.
        app.repair.last_repair = Some((2, 0));

        let state = build_state(&app);
        assert_eq!(state.stage, 3);
        assert_eq!(state.headline.as_str(), "Your PC is in good shape");
        assert!(!state.subtitle.contains("repaired successfully"));
    }

    /// Off-screen visual verification helper (run manually with
    /// `cargo test --locked --lib gui::views::easy::tests::dump_easy_mode_screenshots -- --ignored --test-threads=1`).
    /// Writes Dark & Light mode PNGs at 960x640 and 1280x820 into
    /// `WINMEDIC_SCREENSHOT_DIR` (or a temp directory) without opening a window.
    #[test]
    #[ignore = "manual off-screen screenshot generator for visual inspection"]
    fn dump_easy_mode_screenshots() {
        use crate::config::ThemePreference;
        use crate::gui::{MainWindow, bridge};
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, PlatformError, WindowAdapter};
        use slint::{PhysicalSize, Rgb8Pixel};
        use std::cell::RefCell;
        use std::path::PathBuf;

        thread_local! {
            static CAPTURED: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
        }

        struct ShotPlatform {
            started: Instant,
        }

        impl Platform for ShotPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                let win = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
                CAPTURED.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&win)));
                Ok(win)
            }

            fn duration_since_start(&self) -> Duration {
                self.started.elapsed()
            }
        }

        let _ = slint::platform::set_platform(Box::new(ShotPlatform {
            started: Instant::now(),
        }));

        let out_dir = std::env::var_os("WINMEDIC_SCREENSHOT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("winmedic_easy_shots"));
        std::fs::create_dir_all(&out_dir).expect("create screenshot output dir");

        let save_shot = |name: &str, mut app: App, width: u32, height: u32| {
            CAPTURED.with(|slot| *slot.borrow_mut() = None);
            let window = MainWindow::new().expect("instantiate MainWindow offscreen");
            let sw = CAPTURED
                .with(|slot| slot.borrow().clone())
                .expect("capture MinimalSoftwareWindow");
            sw.set_size(PhysicalSize::new(width, height));
            let mut ui = bridge::UiState::default();
            bridge::sync_to_window(&window, &mut app, &mut ui);
            slint::platform::update_timers_and_animations();
            sw.request_redraw();

            let mut pixels = vec![Rgb8Pixel::new(0, 0, 0); (width * height) as usize];
            let drawn = sw.draw_if_needed(|renderer| {
                renderer.render(&mut pixels, width as usize);
            });
            assert!(drawn, "frame must draw for {name}");

            let mut raw = Vec::with_capacity(pixels.len() * 3);
            for p in pixels {
                raw.push(p.r);
                raw.push(p.g);
                raw.push(p.b);
            }

            let path = out_dir.join(format!("{name}.png"));
            let file = std::fs::File::create(&path).expect("create png");
            let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width, height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().expect("png header");
            writer.write_image_data(&raw).expect("png data");
        };

        let make_scanning = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.scan.is_scanning = true;
            app.scan.overall_progress = 72;
            app.scan.started_at = Some(Instant::now() - Duration::from_secs(48));
            for m in &mut app.scan.module_progress_list {
                m.is_done = true;
            }
            if let Some(m) = app.scan.module_progress_list.first_mut() {
                m.is_done = false;
                m.step = "Checking Windows component store (DISM)".to_string();
            }
            app
        };

        let make_repairing = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.repair.is_fixing = true;
            app.repair.total_to_fix = 3;
            app.repair.fixed_count = 1;
            app.repair.current_fix_title = "Repair Windows component store".to_string();
            app.repair.step_percent = Some(45.0);
            app.repair.step_since = Some(Instant::now() - Duration::from_secs(185));
            app
        };

        let make_result_issues = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.scan.duration = Some(Duration::from_secs(38));
            app.scan.health_score = 62;
            let mut dism = sample_issue("sys_dism_corrupt", Severity::Critical)
                .with_benefit(RepairBenefit::SystemFiles)
                .with_pace(RepairPace::Long)
                .with_reclaimable_bytes(3 * 1024 * 1024 * 1024)
                .with_requires_reboot(true);
            dism.is_selected = true;
            let net = sample_issue("net_dns_failure", Severity::Warning)
                .with_benefit(RepairBenefit::Internet);
            let mut manual = sample_issue("manual_only", Severity::Warning);
            manual.is_selected = false;
            app.issues = vec![dism, net, manual];
            app
        };

        let make_result_healthy = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.scan.duration = Some(Duration::from_secs(24));
            app.scan.health_score = 100;
            app
        };

        let make_result_repaired = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.scan.duration = Some(Duration::from_secs(24));
            app.scan.health_score = 100;
            let mut fixed = sample_issue("storage_temp_bloat", Severity::Warning);
            fixed.is_fixed = true;
            app.issues = vec![fixed];
            app.repair.last_repair = Some((2, 0));
            app
        };

        let make_restart = |theme: ThemePreference| {
            let mut app = App::new();
            app.config.theme = theme;
            app.scan.duration = Some(Duration::from_secs(20));
            let mut reboot_issue =
                sample_issue("sys_dism_corrupt", Severity::Critical).with_requires_reboot(true);
            reboot_issue.is_fixed = true;
            reboot_issue.is_reboot_pending = true;
            app.issues = vec![reboot_issue];
            app
        };

        for (tag, theme) in [
            ("dark", ThemePreference::Dark),
            ("light", ThemePreference::Light),
        ] {
            let mut unscanned = App::new();
            unscanned.config.theme = theme;
            save_shot(&format!("01_unscanned_{tag}_960x640"), unscanned, 960, 640);
            save_shot(
                &format!("02_scanning_{tag}_960x640"),
                make_scanning(theme),
                960,
                640,
            );
            save_shot(
                &format!("03_repairing_{tag}_960x640"),
                make_repairing(theme),
                960,
                640,
            );
            save_shot(
                &format!("04_result_issues_{tag}_960x640"),
                make_result_issues(theme),
                960,
                640,
            );
            save_shot(
                &format!("05_result_healthy_{tag}_960x640"),
                make_result_healthy(theme),
                960,
                640,
            );
            save_shot(
                &format!("06_result_repaired_{tag}_960x640"),
                make_result_repaired(theme),
                960,
                640,
            );
            save_shot(
                &format!("07_restart_{tag}_960x640"),
                make_restart(theme),
                960,
                640,
            );
        }
        save_shot(
            "08_result_issues_dark_1280x820",
            make_result_issues(ThemePreference::Dark),
            1280,
            820,
        );
    }
}
