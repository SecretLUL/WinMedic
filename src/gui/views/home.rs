//! Scan, review and repair, on one page.
//!
//! The header answers the two questions a user opens the window with — what
//! state is this machine in, and what should I do now — and offers exactly the
//! action that answers the second one. The body shows whatever that state has
//! to show: the checks while a scan runs, the findings once there are any, and
//! the list of checks when there is nothing to report.
//!
//! That is Advanced mode. Easy mode draws its own page, [`super::easy`].

use super::{easy, findings};
use crate::app::App;
use crate::engine::issue::{Issue, Severity};
use crate::gui::{motion, theme};
use crate::modules::ModuleStatus;
use crate::modules::devices::PRINT_QUEUE_STUCK;
use eframe::egui::{self, RichText};
use std::collections::VecDeque;
use std::time::Duration;

pub fn show(ui: &mut egui::Ui, app: &mut App) {
    if !app.config.advanced_mode {
        easy::show(ui, app);
        return;
    }

    header(ui, app);
    ui.add_space(6.0);
    ui.separator();

    // Before the body, so the body gets whatever height the log leaves.
    log_panel(ui, app);

    if app.scan.is_scanning || app.issues.is_empty() {
        checks(ui, app);
    } else {
        findings::show(ui, app);
    }
}

fn open_findings(app: &App) -> usize {
    app.issues.iter().filter(|i| !i.is_fixed).count()
}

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

/// Whether repairing `issue` deletes files. No restore point brings them
/// back: System Restore reverts system files, registry settings and installed
/// programs, "without affecting your personal files". Every cleanup measures
/// what it frees, except DISM's component store cleanup, the icon cache and
/// the print queue.
pub(crate) fn deletes_files(issue: &Issue) -> bool {
    issue.deletes_files
        || issue.reclaimable_bytes.is_some()
        || matches!(
            issue.id.as_str(),
            "sys_clean_winsxs" | "storage_icon_cache_bloated" | PRINT_QUEUE_STUCK
        )
}

/// Whether a repair the next run makes deletes files.
pub(super) fn deletes_ticked_files(app: &App) -> bool {
    app.issues
        .iter()
        .any(|i| i.will_repair() && deletes_files(i))
}

pub(super) fn has_scanned(app: &App) -> bool {
    app.scan.duration.is_some() || app.scan.last_timestamp.is_some() || !app.issues.is_empty()
}

/// What the page has to say, in either mode: each is a page of its own to
/// the eye, and comes in as one ([`motion::entrance`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Stage {
    Unscanned,
    Scanning,
    Repairing,
    Result,
}

pub(crate) fn stage(app: &App) -> Stage {
    if app.scan.is_scanning {
        Stage::Scanning
    } else if app.repair.is_fixing {
        Stage::Repairing
    } else if !has_scanned(app) {
        Stage::Unscanned
    } else {
        Stage::Result
    }
}

/// The one button per state that moves the user forward.
///
/// Filled, so the eye finds it first. Every other control on the page is a
/// plain button and can wait.
fn primary(ui: &mut egui::Ui, enabled: bool, text: &str, key: &str) -> egui::Response {
    theme::primary_button(
        ui,
        enabled,
        RichText::new(text),
        Some(key),
        egui::vec2(0.0, 28.0),
    )
}

/// The button that stops a scan or a repair run. While a filter is set, Esc
/// clears that first, so the button shows the key only when Esc stops.
fn cancel(ui: &mut egui::Ui, app: &App, text: &str) -> egui::Response {
    if app.has_active_filters() {
        ui.button(text)
    } else {
        ui.add(theme::keyed(ui, text, "Esc"))
    }
}

fn header(ui: &mut egui::Ui, app: &mut App) {
    let palette = theme::palette(ui);

    if app.scan.is_scanning {
        headline(ui, "Scanning this PC...", None);
        progress(ui, app.scan.overall_progress as f32 / 100.0, None);
        let mut line = vec![format!("{}% complete", app.scan.overall_progress)];
        if let Some(elapsed) = app.scan_elapsed() {
            line.push(format!("running for {}", format_duration(elapsed)));
        }
        let running: Vec<&str> = app
            .scan
            .module_progress_list
            .iter()
            .filter(|m| !m.is_done && m.percent > 0)
            .map(|m| m.name.as_str())
            .collect();
        if !running.is_empty() {
            line.push(format!("checking {}", running.join(", ")));
        }
        ui.add(egui::Label::new(line.join(" · ")).truncate());
        ui.add_space(4.0);
        if cancel(ui, app, "Cancel scan").clicked() {
            app.cancel_current_operation();
        }
    } else if app.repair.is_fixing {
        headline(
            ui,
            if app.dry_run {
                "Simulating repairs..."
            } else {
                "Repairing..."
            },
            None,
        );
        let done = app.repair.fixed_count + app.repair.failed_count;
        progress(
            ui,
            app.repair_fraction(),
            (app.repair.failed_count > 0).then_some(palette.amber),
        );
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
        ui.add(egui::Label::new(line).truncate());
        ui.add_space(4.0);
        if cancel(ui, app, "Cancel repair").clicked() {
            app.cancel_current_operation();
        }
    } else if !has_scanned(app) {
        headline(ui, "This PC has not been checked yet", None);
        ui.label(
            "A scan looks for problems with system files, updates, network, storage, \
             startup entries and more. It only reads - nothing is changed until you \
             choose to repair something.",
        );
        ui.add_space(4.0);
        if primary(ui, true, "Scan now", "S").clicked() {
            app.start_scan();
        }
    } else {
        let open = open_findings(app);
        if open == 0 {
            headline(ui, "No open findings", Some(palette.green));
        } else {
            let worst = [Severity::Critical, Severity::Warning, Severity::Info]
                .into_iter()
                .find(|s| app.issues.iter().any(|i| !i.is_fixed && i.severity == *s))
                .unwrap_or(Severity::Info);
            headline(
                ui,
                &format!(
                    "{open} open {}",
                    if open == 1 { "finding" } else { "findings" }
                ),
                Some(theme::severity_color(ui, worst)),
            );
            // A simulation changes nothing and creates no restore point,
            // whatever Settings say about restore points.
            let text = if app.dry_run {
                "Tick what you want simulated, then click Simulate. A simulation changes \
                 nothing and creates no restore point."
                    .to_string()
            } else {
                let mut text = String::from("Tick what you want fixed, then click Repair.");
                if app.config.create_vss_before_repair {
                    text.push_str(
                        " A restore point is created first. It can undo changes to system \
                         files, the registry and programs.",
                    );
                    if deletes_ticked_files(app) {
                        text.push_str(" Deleted files do not come back.");
                    }
                } else {
                    text.push_str(" Restore points are switched off in Settings.");
                }
                text
            };
            ui.label(text);
        }
        last_runs(ui, app);
        ui.add_space(4.0);
        actions(ui, app, open);
    }

    notices(ui, app);
}

fn headline(ui: &mut egui::Ui, text: &str, color: Option<egui::Color32>) {
    let mut text = theme::heading(ui, text, 18.0);
    if let Some(color) = color {
        text = text.color(color);
    }
    ui.label(text);
}

/// What the bar of a scan or a repair run shows of `fraction`: it runs there,
/// where the value jumps. One bar in both modes, so it goes on where it was
/// when the mode is switched.
pub(super) fn followed(ui: &egui::Ui, fraction: f32) -> f32 {
    motion::follow(ui.ctx(), egui::Id::unique("winmedic_progress"), fraction)
}

fn progress(ui: &mut egui::Ui, fraction: f32, fill: Option<egui::Color32>) {
    let fill = fill.unwrap_or(theme::palette(ui).accent);
    let fraction = followed(ui, fraction);
    ui.add(
        egui::ProgressBar::new(fraction)
            .desired_height(12.0)
            .corner_radius(2)
            .fill(fill),
    );
}

/// When the machine was last scanned and, if a repair ran, how it went.
fn last_runs(ui: &mut egui::Ui, app: &App) {
    let palette = theme::palette(ui);
    ui.horizontal_wrapped(|ui| {
        match (&app.scan.last_timestamp, app.scan.duration) {
            (Some(timestamp), Some(duration)) => {
                ui.label(theme::muted(format!(
                    "Last scan: {timestamp} (took {})",
                    format_duration(duration)
                )));
            }
            (Some(timestamp), None) => {
                ui.label(theme::muted(format!("Last scan: {timestamp}")));
            }
            (None, Some(duration)) => {
                ui.label(theme::muted(format!(
                    "Last scan took {}",
                    format_duration(duration)
                )));
            }
            (None, None) => {}
        }
        ui.label(theme::muted(format!(
            "· Health {} / 100",
            app.scan.health_score
        )));
        if let Some((repaired, failed)) = app.repair.last_repair {
            ui.label(theme::muted("· Last repair:"));
            ui.colored_label(palette.green, format!("{repaired} repaired"));
            if failed > 0 {
                ui.colored_label(palette.red, format!("{failed} failed"));
            }
        }
        // A simulation repairs nothing; while simulating, what it planned.
        if let Some(planned) = app.repair.last_simulation.filter(|_| app.dry_run) {
            ui.label(theme::muted(format!(
                "· Last simulation: {planned} planned"
            )));
        }
    });
}

fn actions(ui: &mut egui::Ui, app: &mut App, open: usize) {
    ui.horizontal(|ui| {
        if open > 0 {
            let selected = selected_for_repair(app);
            let label = repair_label(app.dry_run, selected, "finding");
            if primary(ui, selected > 0, &label, "F")
                .on_disabled_hover_text("Tick at least one finding below first")
                .clicked()
            {
                app.start_repairs();
            }
            if ui.add(theme::keyed(ui, "Scan again", "S")).clicked() {
                app.start_scan();
            }
        } else if primary(ui, true, "Scan again", "S").clicked() {
            app.start_scan();
        }

        let mut dry_run = app.dry_run;
        if theme::checkbox(ui, &mut dry_run, "Simulate only (change nothing)")
            .on_hover_text("D - list the steps each repair would run, without running them")
            .changed()
        {
            app.toggle_dry_run();
        }
    });
}

/// Things the user should know before acting, one line each.
fn notices(ui: &mut egui::Ui, app: &mut App) {
    let palette = theme::palette(ui);

    if !app.scan.is_scanning {
        for (_, name, _, status) in &app.module_statuses {
            if let ModuleStatus::Failed(reason) = status {
                ui.colored_label(
                    palette.red,
                    format!("{name} could not be checked: {reason}"),
                );
            }
        }
    }
}

/// Every diagnostic module, with its progress during a scan and its result after.
fn checks(ui: &mut egui::Ui, app: &mut App) {
    let palette = theme::palette(ui);
    ui.add_space(4.0);
    theme::section(
        ui,
        &format!(
            "What the scan checks ({})",
            app.scan.module_progress_list.len()
        ),
    );
    egui::ScrollArea::vertical()
        .id_salt("checks")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("checks_table")
                .num_columns(3)
                .striped(true)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for module in &app.scan.module_progress_list {
                        ui.label(&module.name).on_hover_text(&module.id);

                        if app.scan.is_scanning {
                            let fill = if module.failure.is_some() {
                                palette.red
                            } else if module.is_done {
                                palette.green
                            } else {
                                palette.accent
                            };
                            let fraction = motion::follow(
                                ui.ctx(),
                                egui::Id::unique(("winmedic_check_progress", &module.id)),
                                module.percent as f32 / 100.0,
                            );
                            ui.add(
                                egui::ProgressBar::new(fraction)
                                    .desired_width(120.0)
                                    .desired_height(10.0)
                                    .corner_radius(2)
                                    .fill(fill),
                            );

                            ui.horizontal(|ui| {
                                let (text, color) = if module.step.is_empty() {
                                    ("Waiting", None)
                                } else if module.failure.is_some() {
                                    (module.step.as_str(), Some(palette.red))
                                } else {
                                    (module.step.as_str(), None)
                                };
                                let text = RichText::new(text);
                                ui.label(match color {
                                    Some(color) => text.color(color),
                                    None if module.step.is_empty() => text.weak(),
                                    None => text,
                                });

                                // How long the current step has been running is
                                // the difference between "working" and "hung"
                                // for a module sitting on a slow DISM call with
                                // nothing to report.
                                if let Some(elapsed) = module.step_elapsed()
                                    && elapsed >= Duration::from_secs(3)
                                {
                                    ui.label(theme::muted(format!(
                                        "({})",
                                        format_duration(elapsed)
                                    )));
                                }
                            });
                        } else {
                            let status = app
                                .module_statuses
                                .iter()
                                .find(|(id, ..)| *id == module.id)
                                .map(|(.., status)| status);
                            // A check that left a part unchecked did not pass
                            // all of it, whatever its findings say (#336).
                            let partly = app
                                .scan
                                .not_checked
                                .iter()
                                .any(|n| n.module_id == module.id);
                            let (text, color) = match status {
                                Some(ModuleStatus::Passed) if partly => {
                                    ("Partly not checked".to_string(), Some(palette.amber))
                                }
                                Some(ModuleStatus::Passed) => {
                                    ("Passed".to_string(), Some(palette.green))
                                }
                                Some(ModuleStatus::Warning(n)) => {
                                    (with_gap(plural(*n, "warning"), partly), Some(palette.amber))
                                }
                                Some(ModuleStatus::Critical(n)) => (
                                    with_gap(plural(*n, "critical finding"), partly),
                                    Some(palette.red),
                                ),
                                Some(ModuleStatus::Failed(error)) => {
                                    (format!("Failed: {error}"), Some(palette.red))
                                }
                                _ => ("Not checked yet".to_string(), None),
                            };
                            let text = RichText::new(text);
                            ui.label(match color {
                                Some(color) => text.color(color),
                                None => text.weak(),
                            });
                            ui.label("");
                        }
                        ui.end_row();
                    }
                });
        });
}

/// A check's findings, and that it left a part unchecked.
fn with_gap(findings: String, partly: bool) -> String {
    if partly {
        format!("{findings}, partly not checked")
    } else {
        findings
    }
}

pub(crate) fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// Which log the panel shows; kept in egui's memory, not in [`App`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Scan,
    Repair,
}

/// The scan log and the repair output, folded away until asked for.
///
/// Both are raw command-level detail. The header and the findings already say
/// what happened; the log is for when the user wants to know how.
/// How high the log opens, and the range it can be dragged to, where the
/// window has the room.
const LOG_DEFAULT_HEIGHT: f32 = 220.0;
const LOG_HEIGHTS: std::ops::RangeInclusive<f32> = 120.0..=600.0;
/// What the page above the open log keeps: the filters, the line that counts
/// the findings, and three of them.
const BODY_MIN_HEIGHT: f32 = 180.0;
/// The share of the room the log gets where the page cannot keep
/// [`BODY_MIN_HEIGHT`] next to a log worth reading.
const LOG_SHARE_WHEN_TIGHT: f32 = 0.4;

/// The smallest and the largest height of the open log where the page has
/// `room` points left under its header.
///
/// The panel took its 220 points whatever was left. On a 1920 x 1080 screen at
/// 175 % the window is 546 points high and the header takes half: the list got
/// one row and a half, and the log's buttons were drawn over the second (#294).
fn log_heights(room: f32) -> (f32, f32) {
    let largest = (room - BODY_MIN_HEIGHT)
        .max(room * LOG_SHARE_WHEN_TIGHT)
        .clamp(0.0, *LOG_HEIGHTS.end());
    (LOG_HEIGHTS.start().min(largest), largest)
}

fn log_panel(ui: &mut egui::Ui, app: &mut App) {
    let open_id = egui::Id::unique("log_panel_open");
    let kind_id = egui::Id::unique("log_panel_kind");
    let mut open = ui.data_mut(|d| *d.get_persisted_mut_or(open_id, false));
    // Until the user picks one, show whichever run happened last. Only a pick
    // is stored: stored on every frame, the default of the first frame, before
    // any repair, would stick.
    let default_kind = if app.repair.is_fixing || app.repair.total_to_fix > 0 {
        LogKind::Repair
    } else {
        LogKind::Scan
    };
    let mut kind = ui
        .data(|d| d.get_temp::<LogKind>(kind_id))
        .unwrap_or(default_kind);

    // Two ids, because a panel remembers its height: the folded bar is one
    // button tall, and the open log must not start out that small.
    let panel = |id: &'static str| {
        egui::Panel::bottom(id)
            .show_separator_line(true)
            .frame(egui::Frame::NONE.inner_margin(egui::Margin {
                top: 6,
                ..Default::default()
            }))
    };
    let (smallest, largest) = log_heights(ui.available_height());
    let folded = panel("log_panel_folded").resizable(false);
    let unfolded = panel("log_panel_open")
        .resizable(true)
        .default_size(LOG_DEFAULT_HEIGHT)
        .size_range(smallest..=largest);

    // The log slides open and shut between the two. `open` is what the panel
    // is on its way to, `shown` what it draws on the way.
    let mut toggle = false;
    egui::Panel::show_switched(ui, &mut open, folded, unfolded, |ui, shown| {
        let open = shown;
        ui.horizontal(|ui| {
            if ui
                .button(if open { "Hide log" } else { "Show log" })
                .clicked()
            {
                toggle = true;
            }
            if open {
                ui.separator();
                for (choice, label) in [
                    (LogKind::Scan, "Scan log"),
                    (LogKind::Repair, "Repair output"),
                ] {
                    if ui.selectable_label(kind == choice, label).clicked() {
                        kind = choice;
                        ui.data_mut(|d| d.insert_temp(kind_id, choice));
                    }
                }
            }
        });
        if open {
            ui.add_space(4.0);
            match kind {
                LogKind::Scan => log_view(ui, "scan_log", &app.scan.log_messages, |_, _| None),
                LogKind::Repair => log_view(
                    ui,
                    "repair_log",
                    &app.repair.console_lines,
                    // The engine already marks its own outcomes in the text, so
                    // colouring on those markers keeps a long run scannable
                    // without the view having to parse anything.
                    |ui, line| {
                        let palette = theme::palette(ui);
                        if line.contains("[X]") || line.contains("Failed") {
                            Some(palette.red)
                        } else if line.contains("[OK]") {
                            Some(palette.green)
                        } else {
                            None
                        }
                    },
                ),
            }
        }
    });

    ui.data_mut(|d| d.insert_persisted(open_id, open != toggle));
}

/// A monospace log that keeps up with a 2000-line buffer.
///
/// Only the rows in view are laid out, so a long run costs the same to draw as
/// a short one. `color` may pick a colour per line from its text.
fn log_view(
    ui: &mut egui::Ui,
    id: &str,
    lines: &VecDeque<String>,
    color: impl Fn(&egui::Ui, &str) -> Option<egui::Color32>,
) {
    egui::Frame::NONE
        .fill(ui.visuals().extreme_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(3)
        .inner_margin(8)
        .show(ui, |ui| {
            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
            egui::ScrollArea::both()
                .id_salt(id)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                // Two lines, not egui's 64 points: in a low window the log
                // gets less than that, and its frame was cut off at the
                // bottom instead of ending above the status bar.
                .min_scrolled_height(2.0 * row_height)
                .show_rows(ui, row_height, lines.len(), |ui, rows| {
                    for line in lines.range(rows) {
                        let mut text = RichText::new(line).monospace();
                        if let Some(color) = color(ui, line) {
                            text = text.color(color);
                        }
                        ui.add(egui::Label::new(text).extend());
                    }
                });
        });
}

/// `1m 04s` rather than `64.213s`, which is what a progress readout wants.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log keeps its own range where the window has the room, gives the
    /// page its 180 points where it has not, and where there is not even room
    /// for both it takes two fifths.
    #[test]
    fn the_log_s_height_follows_the_room_the_page_has() {
        // A large window: the range as it was.
        assert_eq!(log_heights(2000.0), (120.0, 600.0));
        // The smallest window, 960 x 640: the default 220 still fits.
        let (smallest, largest) = log_heights(435.0);
        assert_eq!(smallest, 120.0);
        assert!(largest >= LOG_DEFAULT_HEIGHT, "{largest}");
        // 1920 x 1080 at 175 %: the page keeps its 180 points.
        assert_eq!(log_heights(341.0), (120.0, 161.0));
        // Too little for both: two fifths, and the lower end follows.
        assert_eq!(log_heights(250.0), (100.0, 100.0));
        assert_eq!(log_heights(0.0), (0.0, 0.0));
    }
}
