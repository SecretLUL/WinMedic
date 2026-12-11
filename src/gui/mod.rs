//! The desktop front end.
//!
//! This replaced a ratatui terminal interface, and the replacement was mostly a
//! matter of drawing: [`crate::app::App`] holds the state, [`crate::engine`]
//! reports over channels, and neither had to learn anything about windows. The
//! immediate-mode loop below does what the terminal draw loop did — drain the
//! channels, poll for background results once a second, render every frame
//! from state — because that is the shape the application already had.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`theme`] | Typography, spacing, status and severity colours |
//! | [`motion`] | The short animations between two states of the window |
//! | [`keys`] | egui key events into the neutral [`crate::app::Key`] |
//! | [`modals`] | Confirmation, setting entry and help overlays |
//! | [`views`] | The two views, the findings list and Easy mode's short list |
//! | [`window`] | Locking the window's size in Easy mode, and handing it back |
//! | [`taskbar`] | A scan's or a repair run's progress on the taskbar button |
//! | [`renderer`] | Direct3D 12, and Windows' software renderer where no driver offers it |

pub mod keys;
pub mod modals;
pub mod motion;
pub mod renderer;
pub mod taskbar;
pub mod theme;
pub mod views;
pub mod window;

use crate::app::{App, TAB_SETTINGS, handle_key};
use crate::utils::fs_stats::format_bytes;
use crate::utils::updater::UpdateInfo;
use eframe::egui::{self, RichText};
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use views::home::plural;

/// Navigation destinations, in the order of the `TAB_*` constants.
const TABS: [&str; 2] = ["Scan & Repair", "Settings"];

/// How often to redraw while a scan or repair run is in flight.
///
/// The terminal front end polled every 40ms and this matches it: fast enough
/// that a progress bar moves smoothly, slow enough to stay off the CPU.
const BUSY_REPAINT: Duration = Duration::from_millis(40);

/// How often to redraw when nothing is running.
///
/// Not never, because results still arrive with nobody touching the window:
/// the update check, the restore point list, a scan the background helper
/// finished. Each is drained on the next frame, and this is the longest the
/// window waits for one.
const IDLE_REPAINT: Duration = Duration::from_secs(1);

pub struct WinMedicApp {
    app: App,
    last_poll: Instant,
    window: window::WindowLock,
    taskbar: taskbar::Taskbar,
}

/// Draw the navigation, the current view, the status bar and overlays.
///
/// Separate from [`WinMedicApp::ui`], which owns the parts a test has no use
/// for — reading the keyboard and closing the window — so that a test can put
/// an [`App`] in a given state and assert on what the window then says.
pub fn show(ui: &mut egui::Ui, app: &mut App) {
    // Cloned because the overlays are windows, which are addressed on the
    // context rather than nested inside a `Ui`.
    let ctx = ui.ctx().clone();

    // The introduction takes the whole window: the navigation and the
    // banners are what it has not explained yet.
    if let Some(page) = app.welcome {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(12))
            .show(ui, |ui| {
                motion::entrance(ui, egui::Id::unique(("welcome", page)), |ui| {
                    views::welcome::show(ui, app)
                });
            });
        modals::show(&ctx, app);
        return;
    }

    // So does the one question that follows a first start's introduction.
    if app.usage_question {
        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(12))
            .show(ui, |ui| {
                motion::entrance(ui, egui::Id::unique("usage_question"), |ui| {
                    views::usage::show(ui, app)
                });
            });
        modals::show(&ctx, app);
        return;
    }

    egui::Panel::top("navigation").show(ui, |ui| {
        ui.add_space(4.0);
        navigation(ui, app);
        ui.add_space(4.0);
    });

    // Easy mode's page is the restart prompt itself once nothing else is left.
    let page_asks = app.active_tab != TAB_SETTINGS && views::easy::asks_for_restart(app);
    // A banner slides in under the navigation and out again, so the page
    // below is moved down, not thrown down: the update check answers a
    // moment after the window opened.
    let mut restart = app.restart_pending() && !page_asks;
    banner_panel("restart_banner", theme::caution_fill(ui)).show_collapsible(
        ui,
        &mut restart,
        |ui| restart_banner(ui, app),
    );
    // Not while a scan runs: the notes are the last scan's, and this one may
    // get the check done.
    if app.is_scanning {
        // The next scan's notes start folded.
        ui.data_mut(|data| data.remove::<bool>(not_checked_details_id()));
    }
    let mut not_checked = !app.is_scanning && !app.not_checked.is_empty();
    banner_panel("not_checked_banner", theme::caution_fill(ui)).show_collapsible(
        ui,
        &mut not_checked,
        |ui| not_checked_banner(ui, app),
    );
    let update = app.available_update.clone();
    banner_panel("update_banner", ui.visuals().selection.bg_fill).show_collapsible(
        ui,
        &mut update.is_some(),
        |ui| {
            if let Some(update) = &update {
                update_banner(ui, app, update);
            }
        },
    );
    let mut crashed = app.crash_offer.is_some();
    banner_panel("crash_banner", ui.visuals().faint_bg_color).show_collapsible(
        ui,
        &mut crashed,
        |ui| crash_banner(ui, app),
    );

    egui::Panel::bottom("status_bar").show(ui, |ui| status_bar(ui, app));

    // A page comes up into its place when it is another one than before: the
    // other view, the other mode, or the same view with something else to
    // say, such as a scan's result after the scan.
    let page = match app.active_tab {
        TAB_SETTINGS => egui::Id::unique("settings"),
        _ => egui::Id::unique((app.config.advanced_mode, views::home::stage(app))),
    };
    egui::CentralPanel::default()
        .frame(egui::Frame::central_panel(ui.style()).inner_margin(12))
        .show(ui, |ui| {
            motion::entrance(ui, page, |ui| match app.active_tab {
                TAB_SETTINGS => views::settings::show(ui, app),
                _ => views::home::show(ui, app),
            });
        });

    // Overlays, in the order the terminal front end stacked them: a pending
    // confirmation outranks a setting being edited, which outranks help.
    modals::show(&ctx, app);
}

impl WinMedicApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        if !motion::windows_animates() {
            motion::switch_off(&cc.egui_ctx);
        }

        let mut app = App::from_disk();
        // `App` builds an app that cannot touch the desktop. This is the
        // one place that wants it to: accepting the update dialog should really
        // open a browser, and a repair run should really leave a restore point
        // behind.
        app.enable_real_system_actions();
        app.reconcile_background_integration();
        app.start_update_check();
        app.start_crash_check();

        // Opening in Advanced mode, the window is where eframe put it back.
        let window = if app.config.advanced_mode {
            window::WindowLock::default()
        } else {
            window::WindowLock::remembering(
                cc.storage
                    .and_then(|storage| storage.get_string(window::KEPT_AS))
                    .and_then(|stored| window::Geometry::from_stored(&stored)),
            )
        };

        Self {
            app,
            last_poll: Instant::now(),
            window,
            taskbar: taskbar::Taskbar::of(cc),
        }
    }
}

fn navigation(ui: &mut egui::Ui, app: &mut App) {
    ui.horizontal(|ui| {
        let mut entries = [egui::Rect::NOTHING; TABS.len()];
        for (index, title) in TABS.iter().enumerate() {
            let selected = app.active_tab == index;
            let entry = tab(ui, selected, title);
            entries[index] = entry.rect;
            if entry
                .on_hover_text(format!("Shortcut: {}", index + 1))
                .clicked()
            {
                app.goto_tab(index);
            }
        }
        if let Some(current) = entries.get(app.active_tab) {
            current_page_bar(ui, *current);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.add(theme::keyed(ui, "Help", "?")).clicked() {
                app.show_help = true;
            }
            if ui
                .add_enabled(!app.is_busy(), theme::keyed(ui, "Export report", "E"))
                .on_hover_text("Save the findings as an HTML report")
                .clicked()
            {
                app.status_message = Some(match app.export_report() {
                    Ok(path) => format!("Report exported: {}", path.display()),
                    Err(error) => error,
                });
            }
            // Named after where it goes, the way a BIOS labels the same key.
            let (label, hover) = if app.config.advanced_mode {
                ("Easy mode", "Show only what needs doing")
            } else {
                (
                    "Advanced mode",
                    "Show every finding with its details, the filters, the logs and simulation",
                )
            };
            if ui
                .add(theme::keyed(ui, label, "F7"))
                .on_hover_text(hover)
                .clicked()
            {
                app.toggle_advanced_mode();
            }
        });
    });
}

/// A navigation entry, marked the way Windows 11 marks the current page: its
/// title in the strong text colour over a short accent bar
/// ([`current_page_bar`]), where egui would fill the whole entry with its
/// selection blue.
fn tab(ui: &mut egui::Ui, selected: bool, title: &str) -> egui::Response {
    ui.scope(|ui| {
        let strong = ui.visuals().strong_text_color();
        let visuals = ui.visuals_mut();
        visuals.selection.bg_fill = egui::Color32::TRANSPARENT;
        visuals.selection.stroke.color = strong;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::NONE;
        ui.selectable_label(selected, title)
    })
    .inner
}

/// The accent bar under the navigation entry of the current page, `entry`.
/// One bar for all entries: picking another page, it glides there.
fn current_page_bar(ui: &egui::Ui, entry: egui::Rect) {
    const HALF_WIDTH: f32 = 8.0;
    let (lead, trail) = motion::glide(
        ui.ctx(),
        egui::Id::unique("winmedic_current_page_bar"),
        entry.center().x,
        motion::SLOW,
    );
    // Just below the entry, in the room the panel leaves under it.
    let rows = egui::Rangef::new(entry.bottom() - 0.5, entry.bottom() + 2.5);
    let columns = egui::Rangef::new(lead.min(trail) - HALF_WIDTH, lead.max(trail) + HALF_WIDTH);
    ui.painter().rect_filled(
        egui::Rect::from_x_y_ranges(columns, rows),
        1.5,
        theme::palette(ui).accent,
    );
}

/// What the update banner says to get the update installed, one at a time.
const UPDATE_QUOTES: [&str; 6] = [
    "Even medics need their booster shot.",
    "Physician, heal thyself.",
    "An update a day keeps the bluescreen away.",
    "Doctor's orders: one update, to be taken now.",
    "This medic is still reading last year's textbook.",
    "Fresh medicine just arrived. No appointment needed.",
];

/// How long the update banner keeps one quote before the next.
const QUOTE_SECONDS: u64 = 30;

/// The update banner's quote right now: the quotes take turns in an order
/// shuffled once per start, so none comes twice in a row.
fn update_quote() -> &'static str {
    static TURNS: OnceLock<(Instant, [usize; UPDATE_QUOTES.len()])> = OnceLock::new();
    let (since, order) = TURNS.get_or_init(|| (Instant::now(), shuffled(&RandomState::new())));
    let turn = since.elapsed().as_secs() / QUOTE_SECONDS;
    UPDATE_QUOTES[order[turn as usize % order.len()]]
}

/// The quotes' positions in an order `seed` decides. The standard library
/// seeds every `RandomState` at random, which is all the dice this needs.
fn shuffled(seed: &RandomState) -> [usize; UPDATE_QUOTES.len()] {
    let mut order = std::array::from_fn(|i| i);
    order.sort_by_key(|&i| seed.hash_one(i));
    order
}

/// An update WinMedic has not installed yet, across the top of both modes.
///
/// A repair tool that is behind repairs with yesterday's fixes, so this is
/// not left to the status line, which the next message overwrites. It stays
/// until the update is installed: "Remind me later" closes the dialog, not
/// this. It does not open the dialog by itself — a dialog that appears while
/// someone types takes the keystrokes meant for something else.
fn update_banner(ui: &mut egui::Ui, app: &mut App, update: &UpdateInfo) {
    let text = ui.visuals().selection.stroke.color;
    let line = update_line(app, update);
    let quote = update_quote();
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if app.is_updating {
                // A bar for the download, which can be measured; the steps
                // around it take a second or two and get the spinner. It
                // said "Updating..." beside a spinner and nothing else,
                // however long the download took.
                match app.update_download_fraction() {
                    Some(fraction) => {
                        let fraction =
                            motion::follow(ui.ctx(), egui::Id::unique("update_download"), fraction);
                        ui.add(
                            egui::ProgressBar::new(fraction)
                                .desired_width(UPDATE_BAR_WIDTH)
                                .desired_height(8.0)
                                .corner_radius(2)
                                .fill(text),
                        );
                    }
                    None => busy_spinner(ui),
                }
            } else if update_now(ui, app).clicked() {
                app.show_update_notice();
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(RichText::new(quote).strong().size(15.0).color(text))
                        .truncate(),
                )
                .on_hover_text(quote);
                ui.add(egui::Label::new(RichText::new(&line).color(text)).truncate())
                    .on_hover_text(&line);
            });
        });
    });
}

/// The update banner's button. On Settings `U` restores a snapshot, so
/// there the button shows no key.
fn update_now(ui: &mut egui::Ui, app: &App) -> egui::Response {
    let label = RichText::new("Update now").strong();
    if app.active_tab == TAB_SETTINGS {
        ui.add(egui::Button::new(label))
    } else {
        ui.add(theme::keyed(ui, label, "U"))
    }
}

/// How wide the update banner draws the download's bar.
const UPDATE_BAR_WIDTH: f32 = 180.0;

/// What the update banner says: that an update is there, or how far the one
/// being installed is.
fn update_line(app: &App, update: &UpdateInfo) -> String {
    let latest = version(&update.latest_version);
    if !app.is_updating {
        return format!(
            "WinMedic {latest} is ready, you have {}.",
            version(&update.current_version)
        );
    }
    match app.update_download {
        // Still arriving, against the size the release states.
        Some((received, total)) if received < total => format!(
            "Downloading WinMedic {latest}: {} of {}",
            format_bytes(received),
            format_bytes(total)
        ),
        // A release that states no size: how much has arrived is all there
        // is to say.
        Some((received, 0)) => format!("Downloading WinMedic {latest}: {}", format_bytes(received)),
        // Past the download, the step the update is at.
        Some(_) => app
            .update_step
            .clone()
            .unwrap_or_else(|| format!("Installing WinMedic {latest}...")),
        None => format!("Downloading WinMedic {latest}..."),
    }
}

/// Windows waits for a restart, across the top of both modes until it has had
/// one. WinMedic notices the restart the next time it starts, and only then
/// takes this down.
fn restart_banner(ui: &mut egui::Ui, app: &mut App) {
    let text = ui.visuals().strong_text_color();
    let repairs = app.repairs_waiting_for_restart();
    let detail = if repairs > 0 {
        format!("Restart Windows to finish {}.", plural(repairs, "repair"))
    } else {
        "Windows is waiting for a restart to finish its updates.".to_string()
    };
    ui.horizontal(|ui| {
        ui.label(RichText::new(detail).strong().size(15.0).color(text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let restart = egui::Button::new(RichText::new("Restart now").strong());
            if ui
                .add_enabled(!app.is_busy() && !app.is_updating, restart)
                .clicked()
            {
                app.show_reboot_notice();
            }
        });
    });
}

/// What the scan on screen left unchecked in a check that finished, across
/// the top of both modes until the next scan. A line under the result was
/// easy to miss beside "Your PC is in good shape".
///
/// One line, whatever the scan left: a single sentence is said as it is,
/// several are counted, and "Show details" lists them by check. A PC whose
/// registry and event log refuse leaves sixteen sentences (#338), which as
/// a banner took two thirds of the smallest window.
fn not_checked_banner(ui: &mut egui::Ui, app: &App) {
    let text = ui.visuals().strong_text_color();
    let line = |said: String| RichText::new(said).strong().size(15.0).color(text);
    if let [only] = app.not_checked.as_slice() {
        ui.label(line(only.note.clone()));
        return;
    }

    // The checks in the order they reported.
    let mut checks: Vec<&str> = Vec::new();
    for unchecked in &app.not_checked {
        if !checks.contains(&unchecked.module_id.as_str()) {
            checks.push(&unchecked.module_id);
        }
    }
    let open_id = not_checked_details_id();
    let mut open = ui.data(|data| data.get_temp::<bool>(open_id).unwrap_or(false));
    ui.horizontal(|ui| {
        ui.label(line(format!(
            "{} could not check everything.",
            views::home::plural(checks.len(), "check")
        )));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if open { "Hide details" } else { "Show details" };
            if ui.button(label).clicked() {
                open = !open;
            }
        });
    });
    ui.data_mut(|data| data.insert_temp(open_id, open));
    if !open {
        return;
    }

    ui.add_space(4.0);
    egui::ScrollArea::vertical()
        .id_salt("not_checked_notes")
        .max_height(NOT_CHECKED_DETAILS_HEIGHT)
        // egui's own 64 px is what a banner that slides in would keep.
        .min_scrolled_height(NOT_CHECKED_DETAILS_HEIGHT)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for check in checks {
                let name = app
                    .module_statuses
                    .iter()
                    .find(|(id, ..)| id == check)
                    .map_or(check, |(_, name, ..)| name.as_str());
                ui.label(RichText::new(name).strong().color(text));
                for unchecked in app.not_checked.iter().filter(|n| n.module_id == check) {
                    ui.label(RichText::new(&unchecked.note).color(text));
                }
                ui.add_space(4.0);
            }
        });
}

/// Where the window keeps whether the banner's details are open.
fn not_checked_details_id() -> egui::Id {
    egui::Id::unique("not_checked_details_open")
}

/// As much of the opened details as the smallest window has room for; the
/// rest is scrolled.
const NOT_CHECKED_DETAILS_HEIGHT: f32 = 190.0;

/// WinMedic's own last crash, offered once, at the start after it (#236). A
/// banner and not a dialog: it takes no keys, and the window works on below it.
fn crash_banner(ui: &mut egui::Ui, app: &mut App) {
    let text = ui.visuals().strong_text_color();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("WinMedic ran into an error of its own last time.")
                .strong()
                .size(15.0)
                .color(text),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Dismiss").clicked() {
                app.dismiss_crash_offer();
            }
            if ui.button(RichText::new("Send report").strong()).clicked() {
                app.open_crash_report();
            }
        });
    });
}

/// A banner across the top of the window, below the navigation.
fn banner_panel(id: &'static str, fill: egui::Color32) -> egui::Panel {
    egui::Panel::top(id).frame(
        egui::Frame::NONE
            .fill(fill)
            .inner_margin(egui::Margin::symmetric(12, 8)),
    )
}

/// `v0.5.3`, however the release was tagged.
fn version(tag: &str) -> String {
    format!("v{}", tag.trim_start_matches(['v', 'V']))
}

/// egui's spinner, drawn as `egui::Spinner` draws it but without asking for
/// a repaint.
///
/// `ui.spinner()` asks for one on every frame it is painted, so while it was
/// in the status bar the window redrew on every vsync, 60 to 165 times a
/// second, during every scan and repair: `BUSY_REPAINT` never got to slow it
/// down. This one turns as far as the clock says whenever the window is
/// drawn, which while busy is every `BUSY_REPAINT`.
pub(crate) fn busy_spinner(ui: &mut egui::Ui) {
    let size = ui.spacing().interact_size.y;
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    response.widget_info(|| egui::WidgetInfo::new(egui::Role::ProgressIndicator));
    if !ui.is_rect_visible(rect) {
        return;
    }
    let radius = rect.height().min(rect.width()) * 0.5 - 2.0;
    let points = (radius.round() as u32).clamp(8, 128);
    let time = ui.input(|i| i.time);
    let start = time * std::f64::consts::TAU;
    let end = start + 240f64.to_radians() * time.sin();
    let arc: Vec<egui::Pos2> = (0..points)
        .map(|i| {
            let angle = egui::lerp(start..=end, f64::from(i) / f64::from(points));
            let (sin, cos) = angle.sin_cos();
            rect.center() + radius * egui::vec2(cos as f32, sin as f32)
        })
        .collect();
    ui.painter().add(egui::Shape::line(
        arc,
        egui::Stroke::new(3.0, ui.visuals().strong_text_color()),
    ));
}

fn status_bar(ui: &mut egui::Ui, app: &mut App) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(theme::muted(format!(
                "WinMedic {}",
                env!("CARGO_PKG_VERSION")
            )));
            ui.separator();
            let message = app.status_message.as_deref().unwrap_or("Ready");
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                if app.is_busy() {
                    busy_spinner(ui);
                }
                ui.add(egui::Label::new(message).truncate())
                    .on_hover_text(message);
            });
        });
    });
}

impl WinMedicApp {
    /// Non-drawing per-frame logic extracted so tests can drive `logic()`
    /// without constructing an opaque `eframe::Frame` (e.g. minimized quit).
    pub(crate) fn tick_logic(&mut self, ctx: &egui::Context) {
        self.app.process_background_events();

        if self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.app.poll_external_scan_updates();
            self.last_poll = Instant::now();
        }

        // Here rather than in `ui`, because a minimised window is the one
        // whose taskbar button is being watched.
        self.taskbar.show(taskbar::Progress::of(&self.app));

        // Handle `should_quit` here as well as in `ui()`, so a minimized
        // window whose `ui()` is paused still closes when a deferred quit or
        // self-update restart finishes.
        if self.app.should_quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        // egui only repaints in response to input, and almost nothing this
        // window shows is driven by input: progress bars and log lines come
        // from work happening elsewhere.
        // An update's download and restore-point lookup count too.
        ctx.request_repaint_after(
            if self.app.is_busy() || self.app.is_updating || self.app.restore_points_loading {
                BUSY_REPAINT
            } else {
                IDLE_REPAINT
            },
        );
    }
}

impl eframe::App for WinMedicApp {
    /// Everything that is not drawing.
    ///
    /// eframe calls this before every `ui` pass, and — unlike `ui` — it keeps
    /// calling it while the window is hidden. That is exactly what this work
    /// needs: a scan started before the window was minimised must still drain
    /// its channels, or it would appear to have frozen the moment it was out of
    /// sight and finish all at once on the way back.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick_logic(ctx);
    }

    /// eframe saves the window's own size, which in Easy mode is the locked
    /// one. What Advanced mode gets back goes beside it.
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        let kept = self.window.kept().map(|geometry| geometry.stored());
        storage.set_string(window::KEPT_AS, kept.unwrap_or_default());
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        for key in keys::shortcuts(ui.ctx()) {
            handle_key(&mut self.app, key);
        }

        let current = window::Geometry::of(ui.ctx());
        for command in self.window.commands(self.app.config.advanced_mode, current) {
            ui.ctx().send_viewport_cmd(command);
        }

        show(ui, &mut self.app);
        keys::remember_keyboard_owner(ui.ctx(), self.app.dialog_open());

        // The close button, Alt+F4 or the taskbar: while a mutating operation
        // (repairs, registry restore, or self-update install) runs, the window
        // stays until it has stopped or finished.
        if self.app.is_mutating() && ui.ctx().input(|i| i.viewport().close_requested()) {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.app.request_quit();
        }

        if self.app.should_quit {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{ConfirmRequest, SettingsPage, TAB_COUNT, TAB_HOME};
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::modules::ModuleStatus;
    use crate::safety::audit::AuditEntry;
    use crate::safety::reg_backup::BackupRecord;
    use eframe::egui::accesskit::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    /// Drive one frame of the whole window and hand back the result to query.
    ///
    /// The terminal front end's equivalent read the character buffer back out
    /// of a `TestBackend`. A window has no character buffer, so these assert
    /// against the accessibility tree instead — which is the more honest
    /// target anyway: it is what a screen reader is given, so a label missing
    /// from it is missing for a user, not merely for a test.
    fn window(app: App) -> Harness<'static, App> {
        sized_window(app, (1400.0, 900.0))
    }

    fn sized_window(app: App, size: (f32, f32)) -> Harness<'static, App> {
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_ui_state(|ui, app: &mut App| show(ui, app), app);
        theme::apply(&harness.ctx);
        // A fixed number of frames rather than `run`, which waits for the
        // window to stop asking for repaints: while Windows is asked for the
        // restore points or an update downloads, egui's spinner keeps asking.
        harness.run_steps(3);
        harness
    }

    /// A machine that has never been scanned, with a little history in the
    /// safety views, in Advanced mode.
    fn fresh_app() -> App {
        let mut app = App::new();
        // `App::new` starts in Easy mode with no saved scan. Most of what
        // these tests look for is only drawn in Advanced mode; the Easy mode
        // tests below switch it off.
        app.config.advanced_mode = true;
        // A build that has somewhere to send usage data, so that what it
        // adds to the window is drawn and tested. Nothing is sent: the
        // sender of a test is inert.
        app.usage_receiver = Some(crate::app::usage::tests::RECEIVER);
        app.backup_records = vec![BackupRecord {
            id: "b1".to_string(),
            timestamp: "2026-01-01 12:00:00".to_string(),
            description: "Startup entry removed".to_string(),
            key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
            file_path: r"C:\backups\b1.reg".to_string(),
        }];
        // A line of the captured list (tests/fixtures/README.md), as Settings
        // gets it.
        app.vss_restore_points = crate::safety::restore_point::settings_lines(
            "255 | WinMedic Auto-Restore Point (before repairs) | 20261009201051.313055-000",
        );
        app.audit_entries = vec![AuditEntry {
            timestamp: "2026-01-01 12:00:00".to_string(),
            action_type: "FIX".to_string(),
            module_id: "registry_startup".to_string(),
            title: "Disabled a startup entry".to_string(),
            status: "SUCCESS".to_string(),
            details: String::new(),
        }];
        app
    }

    fn issue(id: &str, title: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "network",
            title,
            "Network",
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    /// A finished scan and a finished repair run: findings to review, a module
    /// that gave up, and a log for each.
    fn scanned_app() -> App {
        let mut app = fresh_app();
        app.issues = vec![
            issue("a", "DNS cache full", Severity::Critical),
            issue("b", "Temp bloat files", Severity::Warning),
        ];
        app.health_score = 60;
        app.last_scan_timestamp = Some("2026-09-22 14:30:00".to_string());
        app.scan_duration = Some(Duration::from_secs(74));
        app.push_scan_log("Module 'network' finished.");
        // Shaped the way `app::events` shapes it when the engine reports: a
        // module that failed carries both the reason and the step line that
        // states it, and its dashboard status says the same.
        if let Some(module) = app.module_progress_list.get_mut(1) {
            module.percent = 100;
            module.is_done = true;
            module.failure = Some("DISM returned 0x800f081f".to_string());
            module.step = "Failed - DISM returned 0x800f081f".to_string();
        }
        if let Some(status) = app.module_statuses.get_mut(1) {
            status.3 = ModuleStatus::Failed("DISM returned 0x800f081f".to_string());
        }

        app.total_to_fix = 3;
        app.fixed_count = 2;
        app.failed_count = 1;
        app.last_repair = Some((2, 1));
        app.push_repair_log("[OK] DNS cache flushed.");
        app.push_repair_log("[X] Failed: access denied.");
        app
    }

    fn easy(mut app: App) -> App {
        app.config.advanced_mode = false;
        app
    }

    fn easy_fresh_app() -> App {
        easy(fresh_app())
    }

    fn easy_scanned_app() -> App {
        easy(scanned_app())
    }

    /// Both states the main view is built around — nothing scanned, and a run
    /// with findings, a failure and a repair behind it — in both modes.
    const FIXTURES: [fn() -> App; 4] = [fresh_app, scanned_app, easy_fresh_app, easy_scanned_app];

    /// A window that also reads the keyboard, the way [`WinMedicApp::ui`] does.
    fn window_with_keys(app: App) -> Harness<'static, App> {
        window_with_keys_at(app, egui::vec2(1400.0, 900.0))
    }

    fn window_with_keys_at(app: App, size: egui::Vec2) -> Harness<'static, App> {
        let mut harness = Harness::builder().with_size(size).build_ui_state(
            |ui, app: &mut App| {
                for key in keys::shortcuts(ui.ctx()) {
                    handle_key(app, key);
                }
                show(ui, app);
                keys::remember_keyboard_owner(ui.ctx(), app.dialog_open());
            },
            app,
        );
        theme::apply(&harness.ctx);
        harness.run_steps(3);
        harness
    }

    /// Layout only fails at draw time, so a view no window size can satisfy
    /// fails here rather than in front of a user. The smallest size is the
    /// one Easy mode locks the window at, so every view has to fit it.
    #[test]
    fn every_view_draws_at_small_and_large_window_sizes() {
        let smallest = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        for tab in 0..TAB_COUNT {
            for fixture in FIXTURES {
                // 960 x 527: what is left of 1920 x 1080 at 175 %.
                for size in [smallest, (960.0, 527.0), (1400.0, 900.0), (1920.0, 1200.0)] {
                    // Settings is five pages; the other view is one.
                    let pages = if tab == TAB_SETTINGS {
                        SettingsPage::ALL.len()
                    } else {
                        1
                    };
                    for page in 0..pages {
                        let mut app = fixture();
                        app.active_tab = tab;
                        app.open_settings_page(SettingsPage::ALL[page]);
                        let harness = sized_window(app, size);

                        let help = harness.get_by_label("Help").rect();
                        assert!(
                            help.bottom() < 60.0 && help.right() <= size.0,
                            "view {tab}: the navigation lost its Help button at {size:?}: {help:?}"
                        );
                        for title in TABS {
                            assert!(
                                harness.query_by_label(title).is_some(),
                                "view {tab} at {size:?} did not draw its navigation entry {title}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_navigation_offers_exactly_two_views() {
        // The navigation and the `TAB_*` constants index each other, so they
        // have to agree; a label added to one without the other silently
        // misroutes every click past it.
        assert_eq!(TABS.len(), TAB_COUNT);

        let harness = window(scanned_app());
        for title in TABS {
            assert!(harness.query_by_label(title).is_some(), "missing: {title}");
        }

        // The four tabs merged into one page must not come back as labels the
        // user can look for, and neither may the settings view's old name.
        for retired in [
            "Dashboard",
            "Health Scan",
            "Issue Triage",
            "Repair Center",
            "Backups & Logs",
            "Settings & Safety",
        ] {
            assert!(
                harness.query_by_label(retired).is_none(),
                "retired tab is back: {retired}"
            );
        }
    }

    #[test]
    fn navigation_buttons_open_their_destination() {
        let mut harness = window(scanned_app());
        for (index, title) in TABS.iter().enumerate().rev() {
            harness.get_by_label(title).click();
            harness.run();
            assert_eq!(harness.state().active_tab, index);
        }
    }

    /// The first thing a new user sees has to tell them what to do.
    #[test]
    fn a_machine_never_scanned_is_asked_to_scan_and_nothing_else() {
        let harness = window(fresh_app());

        assert!(
            harness
                .query_by_label_contains("has not been checked yet")
                .is_some()
        );
        assert!(harness.query_by_label("Scan now").is_some());
        assert_eq!(
            harness
                .query_all_by(|node| {
                    node.role() == Role::Button
                        && node
                            .label()
                            .is_some_and(|label| label.starts_with("Repair"))
                })
                .count(),
            0,
            "there is nothing to repair yet, so no button may offer to"
        );
        assert!(
            harness
                .query_by_label_contains("What the scan checks")
                .is_some(),
            "and the page says what a scan covers"
        );
    }

    /// Once there are findings, the header counts them and the button repairs
    /// exactly what is ticked.
    #[test]
    fn findings_are_counted_and_the_repair_button_follows_the_ticks() {
        let mut harness = window(scanned_app());

        assert!(harness.query_by_label("2 open findings").is_some());
        assert!(harness.query_by_label("Repair 2 findings").is_some());

        harness.get_by_label("Select none").click();
        harness.run();
        assert!(
            harness.query_by_label("Repair").is_some(),
            "nothing ticked: the button stays, without a count"
        );
    }

    #[test]
    fn the_header_displays_exact_last_scan_timestamp() {
        let mut app = scanned_app();
        app.scan_duration = Some(Duration::from_secs(15));

        let harness = window(app);
        assert!(
            harness
                .query_by_label_contains("Last scan: 2026-09-22 14:30:00 (took 15s)")
                .is_some()
        );
    }

    /// A finished run has to be legible after the fact: which module gave up
    /// and why, and what the repair pass managed. The failure line matters
    /// most — a module that quit mid-scan is the single thing a user most
    /// needs to see.
    #[test]
    fn a_finished_run_reports_its_failures_and_repairs() {
        let harness = window(scanned_app());

        assert!(
            harness
                .query_by_label_contains("could not be checked: DISM returned 0x800f081f")
                .is_some(),
            "a module that failed must say so"
        );
        assert!(harness.query_by_label("2 repaired").is_some());
        assert!(harness.query_by_label("1 failed").is_some());
    }

    /// A check that finished but left a part unchecked says so in a banner
    /// after the scan, in both modes: the log that also has it is folded
    /// away. Not while the next scan runs, which may get the check done.
    #[test]
    fn a_finished_run_says_what_it_left_unchecked() {
        let note =
            "The component store was not checked: DISM's analysis took longer than 15 minutes.";
        for mode in [scanned_app, easy_scanned_app] {
            let mut app = mode();
            app.not_checked = crate::modules::NotChecked::of("system_cleaner", &[note.to_string()]);
            let harness = window(app);
            assert!(harness.query_by_label(note).is_some());
        }
        assert!(window(scanned_app()).query_by_label(note).is_none());

        let mut scanning = scanned_app();
        scanning.not_checked =
            crate::modules::NotChecked::of("system_cleaner", &[note.to_string()]);
        scanning.is_scanning = true;
        assert!(window(scanning).query_by_label(note).is_none());
    }

    /// #338: many checks can leave a part unchecked at once. The banner
    /// stays one line that counts them, and lists them by check on request.
    #[test]
    fn several_notes_are_one_line_until_their_details_are_asked_for() {
        let network = [
            "The proxy was not checked.".to_string(),
            "The Winsock catalog was not checked.".to_string(),
        ];
        let storage = ["The drives' health was not checked.".to_string()];
        for mode in [scanned_app, easy_scanned_app] {
            let mut app = mode();
            app.not_checked = crate::modules::NotChecked::of("network", &network);
            app.not_checked
                .extend(crate::modules::NotChecked::of("storage", &storage));
            let mut harness = window(app);
            assert!(
                harness
                    .query_by_label("2 checks could not check everything.")
                    .is_some()
            );
            assert!(harness.query_by_label(network[0].as_str()).is_none());

            harness.get_by_label("Show details").click();
            harness.run_steps(3);
            for note in network.iter().chain(&storage) {
                assert!(harness.query_by_label(note.as_str()).is_some(), "{note}");
            }
            harness.get_by_label("Hide details").click();
            harness.run_steps(3);
            assert!(harness.query_by_label(network[0].as_str()).is_none());
        }
    }

    /// However many notes there are, the opened details keep their height,
    /// so what is under the banner stays in the smallest window.
    #[test]
    fn the_opened_details_keep_their_height() {
        // Where the line under the banner is with `count` notes in it.
        let under = |count: usize| {
            let notes: Vec<String> = (1..=count)
                .map(|n| format!("Part {n} was not checked: Windows did not answer."))
                .collect();
            let mut app = fresh_app();
            app.not_checked = crate::modules::NotChecked::of("network", &notes);
            let mut harness = Harness::builder()
                .with_size(crate::gui::window::MIN_SIZE)
                .build_ui_state(
                    |ui, app: &mut App| {
                        not_checked_banner(ui, app);
                        ui.label("Under the banner");
                    },
                    app,
                );
            harness.run_steps(3);
            let folded = harness.get_by_label("Under the banner").rect().min.y;
            harness.get_by_label("Show details").click();
            harness.run_steps(3);
            assert!(harness.query_by_label(notes[0].as_str()).is_some());
            (
                folded,
                harness.get_by_label("Under the banner").rect().min.y,
            )
        };
        let (folded, open) = under(16);
        assert!(folded < 40.0, "the folded banner ends at {folded}");
        assert!(
            open <= folded + NOT_CHECKED_DETAILS_HEIGHT + 20.0,
            "sixteen notes end at {open}"
        );
        assert_eq!(under(40), (folded, open));
        assert!(under(2).1 < open, "few notes are as high as they are");
    }

    /// #336: the row of a check that left a part unchecked read "Passed"
    /// right under the banner that said so.
    #[test]
    fn a_check_that_left_a_part_unchecked_is_not_listed_as_passed() {
        let scanned = |cleaner: ModuleStatus| {
            let mut app = fresh_app();
            app.last_scan_timestamp = Some("2026-11-18 21:30:00".to_string());
            for status in &mut app.module_statuses {
                status.3 = if status.0 == "system_cleaner" {
                    cleaner.clone()
                } else {
                    ModuleStatus::Passed
                };
            }
            app.not_checked = crate::modules::NotChecked::of(
                "system_cleaner",
                &["The component store was not checked.".to_string()],
            );
            window(app)
        };

        let passed = scanned(ModuleStatus::Passed);
        assert_eq!(passed.query_all_by_label("Partly not checked").count(), 1);
        let others = passed.query_all_by_label("Passed").count();
        assert!(others > 0, "the other checks passed");

        let warned = scanned(ModuleStatus::Warning(2));
        assert!(
            warned
                .query_by_label("2 warnings, partly not checked")
                .is_some()
        );
        assert_eq!(warned.query_all_by_label("Passed").count(), others);
    }

    /// #181: a simulation of three findings repairs nothing. The header says
    /// what it planned, and once simulation is off, how the last real repair
    /// run went.
    #[test]
    fn a_simulation_is_not_reported_as_a_repair() {
        use crate::engine::runner::RepairEvent;

        let mut app = scanned_app();
        app.issues
            .push(issue("c", "Proxy left on", Severity::Warning));
        app.dry_run = true;
        app.is_fixing = true;
        app.total_to_fix = 3;
        app.fixed_count = 0;
        app.failed_count = 0;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        app.repair_event_rx = Some(rx);
        for id in ["a", "b", "c"] {
            tx.try_send(RepairEvent::FixFinished {
                issue_id: id.to_string(),
                result: Ok(crate::modules::Repaired::Changed("Simulated".to_string())),
            })
            .unwrap();
        }
        tx.try_send(RepairEvent::AllRepairsCompleted {
            fixed_count: 3,
            failed_count: 0,
        })
        .unwrap();
        app.process_background_events();
        let mut harness = window(app);

        assert!(harness.query_by_label("3 open findings").is_some());
        assert!(harness.query_by_label("3 repaired").is_none());
        assert!(
            harness
                .query_by_label_contains("Last simulation: 3 planned")
                .is_some()
        );

        harness
            .get_by_label("Simulate only (change nothing)")
            .click();
        harness.run();
        assert!(!harness.state().dry_run);
        assert!(harness.query_by_label("2 repaired").is_some());
        assert!(harness.query_by_label("1 failed").is_some());
        assert!(harness.query_by_label_contains("Last simulation").is_none());
    }

    /// While a scan runs, the page shows every check and how far it got.
    #[test]
    fn a_running_scan_shows_each_check() {
        let mut app = scanned_app();
        app.is_scanning = true;
        app.scan_overall_progress = 40;
        let harness = window(app);

        assert!(harness.query_by_label("Scanning this PC...").is_some());
        assert!(harness.query_by_label("Cancel scan").is_some());
        assert!(
            harness
                .query_by_label_contains("running for 1m 14s")
                .is_some(),
            "the elapsed time is missing"
        );
        assert!(
            harness
                .query_by_label("Failed - DISM returned 0x800f081f")
                .is_some(),
            "a module that failed mid-scan must say so"
        );
    }

    /// A busy window is redrawn every `BUSY_REPAINT`, 25 times a second, and
    /// nothing it draws may ask for more. egui's spinner asks for a repaint
    /// on every frame it is painted, so the status bar's made the window
    /// redraw at the display's refresh rate next to DISM or SFC (#280).
    #[test]
    fn a_busy_window_asks_for_no_repaint_of_its_own() {
        for (scanning, fixing) in [(true, false), (false, true)] {
            let mut app = scanned_app();
            app.is_scanning = scanning;
            app.is_fixing = fixing;
            let mut harness = window(app);
            // Still there for a screen reader.
            assert!(
                harness
                    .query_all_by_role(Role::ProgressIndicator)
                    .next()
                    .is_some()
            );
            // `try_run` gives up when the window keeps asking for repaints.
            assert!(
                harness.try_run().is_ok(),
                "scanning {scanning}, fixing {fixing}: the window asks for a repaint on every frame"
            );
            // Nor does a bar on its way to a new value: it moves when the
            // window is drawn.
            harness.state_mut().scan_overall_progress = 90;
            assert_eq!(
                harness.try_run().ok(),
                Some(1),
                "scanning {scanning}, fixing {fixing}: the progress bar asks for repaints"
            );
        }
    }

    /// A window drawn 60 times a second, as a display draws it: the tests'
    /// own quarter of a second per frame is longer than any animation.
    fn animated_window(app: App) -> Harness<'static, App> {
        let mut harness = Harness::builder()
            .with_size(egui::vec2(1400.0, 900.0))
            .with_step_dt(1.0 / 60.0)
            .with_max_steps(60)
            .build_ui_state(|ui, app: &mut App| show(ui, app), app);
        theme::apply(&harness.ctx);
        // A test window has its animations switched off.
        let animation_time = egui::Style::default().animation_time;
        harness
            .ctx
            .all_styles_mut(|style| style.animation_time = animation_time);
        harness.run_steps(3);
        harness
    }

    /// A page comes up into its place and ends exactly where a window that
    /// never animated draws it. On the way it is the whole page already, for
    /// a screen reader and for a click.
    #[test]
    fn a_page_that_came_in_stands_where_it_is_drawn_at_once() {
        // A line only the page has: its title is in the list of pages too.
        let line = SettingsPage::Repairs.summary();
        let mut settings = fresh_app();
        settings.active_tab = TAB_SETTINGS;
        let at_once = window(settings).get_by_label(line).rect();

        let mut harness = animated_window(fresh_app());
        harness.get_by_label("Settings").click();
        harness.step();
        let coming = harness.get_by_label(line).rect();
        assert!(
            coming.top() > at_once.top() && coming.top() <= at_once.top() + 12.0,
            "on its way at {coming:?}, its place is {at_once:?}"
        );
        assert_eq!(coming.left(), at_once.left());

        // `run` gives up on an animation that does not end.
        harness.run();
        assert_eq!(harness.get_by_label(line).rect(), at_once);
    }

    /// Picking another page of Settings from its list brings that page up
    /// into its place the same way, while the list itself stays where it is.
    #[test]
    fn a_settings_page_picked_from_the_list_comes_in_and_the_list_stays() {
        let line = SettingsPage::Scans.summary();
        let at_once = settings_window(fresh_app(), SettingsPage::Scans)
            .get_by_label(line)
            .rect();

        let mut app = fresh_app();
        app.active_tab = TAB_SETTINGS;
        let mut harness = animated_window(app);
        let entry = |harness: &Harness<'static, App>| {
            harness
                .get_by_role_and_label(Role::Tab, SettingsPage::Scans.title())
                .rect()
        };
        let entry_at_rest = entry(&harness);

        harness
            .get_by_role_and_label(Role::Tab, SettingsPage::Scans.title())
            .click();
        harness.step();
        harness.step();
        let coming = harness.get_by_label(line).rect();
        assert!(
            coming.top() > at_once.top() && coming.top() <= at_once.top() + 12.0,
            "on its way at {coming:?}, its place is {at_once:?}"
        );
        assert_eq!(coming.left(), at_once.left());
        assert_eq!(entry(&harness), entry_at_rest, "the list does not move");

        // `run` gives up on an animation that does not end.
        harness.run();
        assert_eq!(harness.get_by_label(line).rect(), at_once);
        assert_eq!(entry(&harness), entry_at_rest);

        // Coming back to Settings from the other view, only the view comes
        // in: the page inside it is the one that was there.
        harness.get_by_label("Scan & Repair").click();
        harness.run();
        harness.get_by_label("Settings").click();
        harness.run();
        assert_eq!(harness.get_by_label(line).rect(), at_once);
    }

    /// A dialog settles from a little larger into the size and place of one
    /// that was open when the window was first drawn.
    #[test]
    fn a_dialog_that_opened_stands_where_it_is_drawn_at_once() {
        let mut help = fresh_app();
        help.show_help = true;
        let at_once = window(help).get_by_label("Close").rect();

        let mut harness = animated_window(fresh_app());
        harness.get_by_label("Help").click();
        harness.run();
        assert!(harness.state().show_help);
        assert_eq!(harness.get_by_label("Close").rect(), at_once);
    }

    /// The log slides open to the height it has in a window that opens it at
    /// once, and shut to the folded bar.
    #[test]
    fn the_log_that_slid_open_stands_where_it_is_drawn_at_once() {
        let mut at_once = window(scanned_app());
        at_once.get_by_label("Show log").click();
        at_once.run();

        let mut harness = animated_window(scanned_app());
        let folded = harness.get_by_label("Show log").rect();
        harness.get_by_label("Show log").click();
        // The click's frame, and the first one of the log on its way.
        harness.run_steps(2);
        let opening = harness.get_by_label("Hide log").rect();
        harness.run();
        let open = harness.get_by_label("Hide log").rect();
        assert_eq!(open, at_once.get_by_label("Hide log").rect());
        assert!(
            open.top() < opening.top() && opening.top() < folded.top(),
            "on its way at {opening:?}, from {folded:?} to {open:?}"
        );

        harness.get_by_label("Hide log").click();
        harness.run();
        assert_eq!(harness.get_by_label("Show log").rect(), folded);
    }

    /// An update found after the window opened: its banner slides in and is
    /// then the banner a window that knew of the update from the start draws.
    #[test]
    fn a_banner_that_slid_in_stands_where_it_is_drawn_at_once() {
        let at_once = window(with_update(fresh_app()))
            .get_by_label("Update now")
            .rect();

        let mut harness = animated_window(fresh_app());
        assert!(harness.query_by_label("Update now").is_none());
        *harness.state_mut() = with_update(fresh_app());
        harness.run();
        assert_eq!(harness.get_by_label("Update now").rect(), at_once);
    }

    /// A repair step that runs for minutes says how far its tool got and how
    /// long it has been at it, so it does not look hung.
    #[test]
    fn a_running_repair_says_how_far_its_step_got() {
        let mut app = scanned_app();
        app.is_fixing = true;
        app.total_to_fix = 8;
        app.fixed_count = 1;
        app.failed_count = 0;
        app.current_fix_title = "Windows component store is corrupted".to_string();
        app.repair_step_percent = Some(62.3);
        app.repair_step_since = Instant::now().checked_sub(Duration::from_secs(252));
        let harness = window(app);

        assert!(
            harness
                .query_by_label_contains(
                    "1 of 8 done · now: Windows component store is corrupted · 62% · running for 4m 1"
                )
                .is_some()
        );
    }

    /// The logs are folded away, and one click away.
    #[test]
    fn both_logs_are_one_click_away() {
        let mut harness = window(scanned_app());
        assert!(
            harness
                .query_by_label_contains("[X] Failed: access denied.")
                .is_none(),
            "the log starts folded"
        );

        harness.get_by_label("Show log").click();
        harness.run();
        assert!(
            harness
                .query_by_label_contains("[X] Failed: access denied.")
                .is_some(),
            "after a repair run, the repair output is what opens"
        );

        harness.get_by_label("Scan log").click();
        harness.run();
        assert!(
            harness
                .query_by_label_contains("Module 'network' finished.")
                .is_some()
        );
    }

    /// #294: on a 1920 x 1080 screen at 175 % the window is 1097 x 546
    /// points. The header takes half of that, and the open log took its 220
    /// points of the rest: its buttons were drawn over the second finding.
    /// The log now leaves the list room, at every size the window can have.
    #[test]
    fn the_open_log_leaves_the_findings_their_room() {
        let smallest = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        // The last one is the log opened on a large screen, at its full 220
        // points, in a window that then gets the small screen's size: what
        // the saved window state brings to a smaller screen.
        let opened_at = [
            (smallest, smallest),
            ((960.0, 527.0), (960.0, 527.0)),
            ((1097.0, 546.0), (1097.0, 546.0)),
            ((1400.0, 900.0), (1400.0, 900.0)),
            ((1400.0, 900.0), (1097.0, 546.0)),
        ];
        for (opened, size) in opened_at {
            let mut harness = sized_window(scanned_app(), opened);
            harness.get_by_label("Show log").click();
            harness.run_steps(4);
            harness.set_size(egui::vec2(size.0, size.1));
            harness.run_steps(4);

            let log = harness.get_by_label("Hide log").rect();
            // The second finding: the first is the selected one, and its
            // title is in the detail pane as well.
            let rows: Vec<_> = harness
                .query_all_by_label_contains("Temp bloat files")
                .map(|row| row.rect())
                .collect();
            assert!(!rows.is_empty(), "{size:?}: the second finding is gone");
            for row in rows {
                assert!(
                    row.bottom() <= log.top(),
                    "{size:?}: the log (from {}) covers the second finding (to {})",
                    log.top(),
                    row.bottom()
                );
            }
            // And the log is still a log: its text is drawn below its buttons,
            // inside the window.
            let line = harness
                .get_by_label_contains("[X] Failed: access denied.")
                .rect();
            assert!(
                line.top() >= log.bottom() && line.bottom() <= size.1,
                "{size:?}: the log's text at {line:?}, its buttons at {log:?}"
            );
        }
    }

    /// #155: the page was drawn before the repair ran. Nothing was picked, so
    /// the log still opens on the run that happened last.
    #[test]
    fn the_log_opens_on_a_repair_that_ran_after_the_page_was_drawn() {
        let mut app = scanned_app();
        app.total_to_fix = 0;
        app.fixed_count = 0;
        app.failed_count = 0;
        app.repair_console_lines.clear();
        let mut harness = window(app);

        let app = harness.state_mut();
        app.total_to_fix = 3;
        app.fixed_count = 2;
        app.failed_count = 1;
        app.push_repair_log("[X] Failed: access denied.");
        harness.run();
        harness.get_by_label("Show log").click();
        harness.run();

        assert!(
            harness
                .query_by_label_contains("[X] Failed: access denied.")
                .is_some(),
            "the repair output is what opens"
        );
        assert!(
            harness
                .query_by_label_contains("Module 'network' finished.")
                .is_none()
        );
    }

    #[test]
    fn confirmation_blocks_clicks_on_the_navigation() {
        let mut app = fresh_app();
        app.pending_confirm = Some(ConfirmRequest::Remove);
        let mut harness = window(app);
        harness.get_by_label("Settings").click();
        harness.run();
        assert_eq!(harness.state().active_tab, TAB_HOME);
        assert!(harness.state().pending_confirm.is_some());
        harness.get_by_label("Cancel").click();
        harness.run();
        assert!(harness.state().pending_confirm.is_none());
    }

    /// A window on the Settings tab, turned to `page`.
    fn settings_window(mut app: App, page: SettingsPage) -> Harness<'static, App> {
        app.active_tab = TAB_SETTINGS;
        app.open_settings_page(page);
        window(app)
    }

    /// The whole point of that merge: none of the safety surface may go
    /// missing. It is spread over the pages now, and each still has its part.
    #[test]
    fn the_settings_view_carries_the_whole_safety_surface() {
        let surface: [(SettingsPage, &[&str]); 5] = [
            (
                SettingsPage::Repairs,
                &[
                    "Create a VSS restore point before repairs",
                    "Back up the registry before changing it",
                    "Restart services automatically",
                ],
            ),
            (
                SettingsPage::Undo,
                &[
                    "Registry backups",
                    "Startup entry removed",
                    "Restore the selected snapshot",
                    "System restore points",
                    "255 | WinMedic Auto-Restore Point (before repairs) | ",
                ],
            ),
            (
                SettingsPage::Scans,
                &[
                    "Temp file threshold",
                    "WinMedicHelper background scan",
                    "Archived findings",
                ],
            ),
            (
                SettingsPage::Logs,
                &["Recent activity", "Disabled a startup entry", "Log folder"],
            ),
            (
                SettingsPage::General,
                &[
                    "Check for updates automatically",
                    "Share anonymous usage data",
                    "Show what is sent",
                    "Remove WinMedic from this PC",
                ],
            ),
        ];
        for (page, expected) in surface {
            let harness = settings_window(fresh_app(), page);
            for expected in expected {
                assert!(
                    harness.query_by_label_contains(expected).is_some(),
                    "{page:?} lost: {expected}"
                );
            }
            // Every page names all of them, so each is one click away.
            for other in SettingsPage::ALL {
                assert!(
                    harness
                        .query_by_role_and_label(Role::Tab, other.title())
                        .is_some(),
                    "{page:?} does not list {other:?}"
                );
            }
            // The restore point's time is a date, not the WMI string (#183).
            assert!(harness.query_by_label_contains("20261009201051").is_none());
        }
    }

    /// One page at a time: what belongs to another page is not drawn, which
    /// is what keeps Easy mode's fixed window from filling up with text.
    #[test]
    fn a_settings_page_shows_only_its_own_part() {
        let harness = settings_window(fresh_app(), SettingsPage::Repairs);
        for elsewhere in [
            "Registry backups",
            "Temp file threshold",
            "Recent activity",
            "Remove WinMedic from this PC",
        ] {
            assert!(
                harness.query_by_label(elsewhere).is_none(),
                "{elsewhere} is on the Repairs page"
            );
        }
    }

    /// The question after a first start's introduction, as the window
    /// draws it.
    fn asked_app() -> App {
        let mut app = easy_fresh_app();
        app.usage_question = true;
        app
    }

    /// The page says all of it at once, in the window Easy mode locks: what
    /// is sent, what never is, where it goes, and both answers.
    #[test]
    fn the_usage_question_says_everything_on_one_page_of_the_smallest_window() {
        let size = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        // 960 x 527: what is left of 1920 x 1080 at 175 %. There the text
        // scrolls, and the two answers stay on screen.
        for size in [size, (960.0, 527.0), (1400.0, 900.0)] {
            let harness = sized_window(asked_app(), size);
            for expected in [
                "Share anonymous usage data?",
                "What is sent",
                "What is never sent",
                "Where it goes",
                "To an example server in Germany",
                "Show exactly what is sent",
                "Nothing is sent unless you choose Yes.",
            ] {
                assert!(
                    harness.query_by_label_contains(expected).is_some(),
                    "the question lost: {expected}"
                );
            }
            for button in ["No, thanks", "Yes, share"] {
                let rect = harness.get_by_label(button).rect();
                assert!(
                    rect.bottom() <= size.1 && rect.right() <= size.0 && rect.left() >= 0.0,
                    "{button} is at {rect:?} in {size:?}"
                );
            }
            // The window behind it is not drawn: nothing to click past it.
            assert!(harness.query_by_label("Settings").is_none());
            assert!(harness.query_by_label("Scan now").is_none());
        }
    }

    #[test]
    fn the_usage_question_is_answered_by_its_two_buttons_only() {
        let mut harness = window(asked_app());
        harness.get_by_label("Yes, share").click();
        harness.run_steps(2);
        assert!(!harness.state().usage_question);
        assert!(harness.state().config.share_usage_data);
        assert!(
            harness.query_by_label("Scan now").is_some(),
            "the window is back"
        );

        let mut harness = window(asked_app());
        harness.get_by_label("No, thanks").click();
        harness.run_steps(2);
        assert!(!harness.state().usage_question);
        assert!(!harness.state().config.share_usage_data);

        // Enter, which moved through the introduction, agrees to nothing.
        let mut harness = window_with_keys(asked_app());
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert!(harness.state().usage_question);
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(!harness.state().usage_question);
        assert!(!harness.state().config.share_usage_data);
    }

    /// The click that left the introduction, made again in the same place,
    /// does not land on Yes.
    #[test]
    fn a_click_where_the_introduction_was_left_does_not_agree() {
        let smallest = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        for size in [smallest, (960.0, 527.0), (1400.0, 900.0)] {
            let yes = sized_window(asked_app(), size)
                .get_by_label("Yes, share")
                .rect();
            for (page, button) in [
                (crate::app::welcome::PAGES - 1, "Get started"),
                (0, "Next"),
                (0, "Skip"),
                (1, "Skip"),
            ] {
                let left_by = sized_window(welcome_app(page), size)
                    .get_by_label(button)
                    .rect();
                assert!(
                    !yes.intersects(left_by),
                    "at {size:?} Yes at {yes:?} is under {button} at {left_by:?}"
                );
            }
        }
    }

    /// From the introduction of a first start to the question, in the
    /// window: read to the end, and skipped.
    #[test]
    fn a_first_start_ends_on_the_usage_question() {
        for leave in ["Get started", "Skip"] {
            let page = if leave == "Skip" {
                0
            } else {
                crate::app::welcome::PAGES - 1
            };
            let mut app = welcome_app(page);
            app.ask_usage_after_welcome = true;
            let mut harness = window(app);
            harness.get_by_label(leave).click();
            harness.run_steps(2);
            assert_eq!(harness.state().welcome, None);
            assert!(
                harness
                    .query_by_label("Share anonymous usage data?")
                    .is_some(),
                "after {leave}"
            );
        }
    }

    /// "Show what is sent" opens the report itself, from the question and
    /// from Settings, and closes again without answering anything.
    #[test]
    fn the_report_can_be_read_before_and_after_the_answer() {
        let mut harness = window_with_keys(asked_app());
        harness.get_by_label("Show exactly what is sent").click();
        harness.run_steps(2);
        assert!(
            harness
                .query_by_label_contains("This is the whole report of a scan")
                .is_some()
        );
        let shown = harness.state().usage_preview.clone().unwrap();
        assert!(shown.contains("\"eventName\": \"scan\""), "{shown}");
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(harness.state().usage_preview.is_none());
        assert!(harness.state().usage_question, "still to be answered");

        let mut harness = settings_window(fresh_app(), SettingsPage::General);
        harness.get_by_label("Show what is sent").click();
        harness.run_steps(2);
        assert!(harness.state().usage_preview.is_some());
        assert!(!harness.state().config.share_usage_data);
        harness.get_by_label("Close").click();
        harness.run_steps(2);
        assert!(harness.state().usage_preview.is_none());
    }

    /// The switch in Settings is the question's answer, changed later.
    #[test]
    fn settings_switch_usage_data_on_and_off() {
        // On: the tick opens the question, with where the data goes, and
        // only its Yes switches it on.
        let mut harness = settings_window(fresh_app(), SettingsPage::General);
        harness.get_by_label("Share anonymous usage data").click();
        harness.run_steps(2);
        assert!(!harness.state().config.share_usage_data);
        assert!(
            harness
                .query_by_label_contains("To an example server in Germany")
                .is_some()
        );
        assert!(harness.query_by_label("Settings > General").is_some());
        harness.get_by_label("Yes, share").click();
        harness.run_steps(2);
        assert!(harness.state().config.share_usage_data);
        assert_eq!(harness.state().active_tab, TAB_SETTINGS);

        // Off: at once.
        harness.get_by_label("Share anonymous usage data").click();
        harness.run_steps(2);
        assert!(!harness.state().config.share_usage_data);
        assert!(!harness.state().usage_question);
    }

    /// A build with nowhere to send it offers nothing: no switch, no link.
    #[test]
    fn a_build_without_a_receiver_offers_no_usage_data() {
        let mut app = fresh_app();
        app.usage_receiver = None;
        let harness = settings_window(app, SettingsPage::General);
        assert!(
            harness
                .query_by_label("Check for updates automatically")
                .is_some()
        );
        assert!(
            harness
                .query_by_label("Share anonymous usage data")
                .is_none()
        );
        assert!(harness.query_by_label("Show what is sent").is_none());
    }

    /// A click on a page's name turns to it, and the keyboard goes along.
    #[test]
    fn the_list_of_pages_turns_the_page() {
        let mut app = fresh_app();
        app.active_tab = TAB_SETTINGS;
        let mut harness = window(app);
        assert_eq!(harness.state().settings_page(), SettingsPage::Repairs);

        for page in [
            SettingsPage::Undo,
            SettingsPage::Logs,
            SettingsPage::Scans,
            SettingsPage::General,
            SettingsPage::Repairs,
        ] {
            harness
                .get_by_role_and_label(Role::Tab, page.title())
                .click();
            harness.run_steps(2);
            assert_eq!(harness.state().settings_page(), page);
            let summary = harness.state().settings_summary(page);
            assert!(harness.query_by_label(summary).is_some());
        }
    }

    /// Every page fits the window Easy mode locks: nothing of it is below
    /// the fold on a PC that has not been repaired often.
    #[test]
    fn every_settings_page_fits_the_smallest_window_without_scrolling() {
        let size = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        let last_line: [(SettingsPage, &str); 5] = [
            (SettingsPage::Repairs, "Restart services automatically"),
            (SettingsPage::Undo, "Refresh"),
            (SettingsPage::Scans, "Nothing archived."),
            (
                SettingsPage::Logs,
                "Every scan, repair, simulation and rollback is recorded here.",
            ),
            (SettingsPage::General, "Remove WinMedic from this PC"),
        ];
        for (page, label) in last_line {
            let mut app = easy_fresh_app();
            app.active_tab = TAB_SETTINGS;
            app.open_settings_page(page);
            let harness = sized_window(app, size);
            let rect = harness.get_by_label(label).rect();
            assert!(
                rect.bottom() <= size.1 - 30.0 && rect.right() <= size.0,
                "{page:?}: {label} is at {rect:?}"
            );
        }
    }

    /// The red button only asks; removing happens in the dialog.
    #[test]
    fn the_remove_button_asks_first() {
        let mut harness = settings_window(fresh_app(), SettingsPage::General);

        harness.get_by_label("Remove WinMedic from this PC").click();
        harness.run();
        assert!(matches!(
            harness.state().pending_confirm,
            Some(ConfirmRequest::Remove)
        ));
    }

    /// A confirmation is a question about the machine, and it has to be visible
    /// whichever view the user happened to be on when it was raised.
    #[test]
    fn a_pending_confirmation_is_drawn_over_every_view() {
        for tab in 0..TAB_COUNT {
            let mut app = fresh_app();
            app.active_tab = tab;
            app.pending_confirm = Some(ConfirmRequest::Remove);

            let harness = window(app);
            assert!(
                harness
                    .query_by_label_contains("REMOVE WINMEDIC FROM THIS PC?")
                    .is_some(),
                "the dialog is missing on view {tab}"
            );
            assert!(
                harness.query_by_label("Cancel").is_some(),
                "and offers no way out on view {tab}"
            );
        }
    }

    /// Every character the window draws must exist in the fonts egui bundles.
    ///
    /// This guard has a specific history. The settings pane announced which
    /// list owned the arrow keys with the glyphs the terminal front end used,
    /// and all three reached the screen as empty boxes: a terminal inherits the
    /// system's font coverage, while a window ships its own, and egui's is a
    /// Latin text face with no arrows or geometric shapes in it. Nothing failed
    /// — it just looked broken.
    #[test]
    fn every_character_the_window_draws_has_a_glyph() {
        for tab in 0..TAB_COUNT {
            for fixture in FIXTURES {
                let mut app = fixture();
                app.active_tab = tab;
                let advanced = app.config.advanced_mode;
                let mut harness = window(app);
                if tab == TAB_HOME && advanced {
                    harness.get_by_label("Show log").click();
                    harness.run();
                }

                // Easy mode before the first scan is the sparsest page the
                // window draws, at 14 strings. Reading only the labels, the
                // mistake this guards against, collects about six.
                let drawn = strings_with_glyphs(&harness, &format!("view {tab}"));
                assert!(
                    drawn >= 10,
                    "view {tab} produced only {drawn} strings, so this asserts on nothing"
                );
            }
        }
        for page in 0..crate::app::welcome::PAGES {
            let harness = window(welcome_app(page));
            let drawn = strings_with_glyphs(&harness, &format!("introduction page {page}"));
            assert!(drawn >= 6, "page {page} produced only {drawn} strings");
        }
    }

    /// Every string `harness` draws, checked for a glyph per character; how
    /// many strings that was.
    fn strings_with_glyphs(harness: &Harness<'static, App>, what: &str) -> usize {
        // Both properties, because AccessKit splits them: an interactive
        // widget carries its text in `label`, while a plain piece of text —
        // which is most of what this window is — is a node of role `Label`
        // carrying its text in `value`. Reading only the former collects the
        // buttons and none of the prose.
        let drawn = std::cell::RefCell::new(Vec::new());
        harness
            .query_all_by(|node| {
                let mut drawn = drawn.borrow_mut();
                drawn.extend(node.label());
                drawn.extend(node.value());
                false
            })
            .count();
        let drawn = drawn.into_inner();

        let font = egui::FontId::proportional(14.0);
        harness.ctx.fonts_mut(|fonts| {
            for label in &drawn {
                for character in label.chars() {
                    assert!(
                        fonts.has_glyph(&font, character),
                        "{what}: no glyph for U+{:04X} ({character:?}) in {label:?}",
                        character as u32
                    );
                }
            }
        });
        drawn.len()
    }

    const GB: u64 = 1024 * 1024 * 1024;

    /// A scan whose findings Easy mode can say something about: a cleanup
    /// that measured its size, and a repair that fixes something you notice.
    fn easy_forecast_app() -> App {
        let mut app = easy_scanned_app();
        app.issues[0].id = "net_dns_failure".to_string();
        app.issues[1].id = "storage_temp_bloat".to_string();
        app.issues[1].reclaimable_bytes = Some(7 * GB);
        app
    }

    /// Easy mode is the page for someone who has never repaired Windows: how
    /// the PC is doing, what Repair will do, two big buttons. Everything a
    /// technician reaches for stays in Advanced mode.
    #[test]
    fn easy_mode_says_how_the_pc_is_and_what_repair_will_do() {
        let harness = window(easy_forecast_app());

        for expected in [
            "2 problems found",
            "Health 60 / 100",
            "What Repair does",
            "Frees about 7.00 GB of disk space",
            "The internet connection is repaired",
            "Health goes up to about 100 / 100",
            "Repair 2 problems",
            "Scan again",
            "A restore point is created first. It can undo changes to system files, settings \
             and programs. Deleted files do not come back.",
        ] {
            assert!(
                harness.query_by_label(expected).is_some(),
                "Easy mode does not say {expected:?}"
            );
        }

        // No list of findings, and nothing a technician reaches for.
        for advanced_only in [
            "DNS cache full",
            "Temp bloat files",
            "Select none",
            "All modules",
            "Show log",
            "Simulate only (change nothing)",
            "Technical details",
        ] {
            assert!(
                harness.query_by_label(advanced_only).is_none(),
                "Easy mode draws {advanced_only:?}"
            );
        }
        assert!(harness.query_by_role(Role::TextInput).is_none());
        assert_eq!(harness.query_all_by_role(Role::CheckBox).count(), 0);

        // A module that gave up is named, but its error text is not.
        assert!(harness.query_by_label_contains("Could not check").is_some());
        assert!(harness.query_by_label_contains("0x800f081f").is_none());
    }

    /// Before the repair starts, the page says about how long it takes: a
    /// minute for the usual cleanups, and no end for a run with DISM in it.
    /// A simulation runs no repair and says nothing.
    #[test]
    fn easy_mode_says_about_how_long_the_repair_takes() {
        const QUICK: &str = "The repair takes about a minute.";
        const LONG: &str = "The repair can take 15 minutes or longer.";

        let harness = window(easy_forecast_app());
        assert!(harness.query_by_label(QUICK).is_some());

        let mut app = easy_forecast_app();
        app.issues[0].id = "sys_dism_corrupt".to_string();
        let harness = window(app);
        assert!(harness.query_by_label(LONG).is_some());
        assert!(harness.query_by_label(QUICK).is_none());

        // Unticked, DISM is not part of the run.
        let mut app = easy_forecast_app();
        app.issues[0].id = "sys_dism_corrupt".to_string();
        app.issues[0].is_selected = false;
        let harness = window(app);
        assert!(harness.query_by_label(QUICK).is_some());

        let mut app = easy_forecast_app();
        app.issues[1].id = "sys_clean_winsxs".to_string();
        let harness = window(app);
        assert!(
            harness
                .query_by_label("The repair takes a few minutes.")
                .is_some()
        );

        let mut app = easy_forecast_app();
        app.issues[0].id = "sys_dism_corrupt".to_string();
        app.dry_run = true;
        let harness = window(app);
        assert!(harness.query_by_label_contains("The repair").is_none());

        // With nothing to repair there is no run to time.
        let mut app = easy_forecast_app();
        for issue in &mut app.issues {
            issue.is_selected = false;
        }
        let harness = window(app);
        assert!(harness.query_by_label_contains("The repair").is_none());
    }

    /// #180: a cleanup deletes files, and System Restore leaves personal
    /// files alone, so no restore point brings them back. The Recycle Bin,
    /// which "Select all" ticks, or any other cleanup: neither page promises
    /// otherwise, and only a ticked cleanup is mentioned.
    #[test]
    fn the_restore_point_is_promised_to_undo_no_deleted_files() {
        let recycle_bin = || {
            issue(
                "sys_clean_recycle_bin",
                "Windows Recycle Bin (1.0 GB, 12 files)",
                Severity::Info,
            )
            .with_reclaimable_bytes(GB)
        };
        const ADVANCED: &str = "A restore point is created first. It can undo changes to \
                                system files, the registry and programs.";
        const GONE: &str = "Deleted files do not come back.";

        for ticked in [true, false] {
            let mut app = scanned_app();
            app.config.create_vss_before_repair = true;
            let mut bin = recycle_bin();
            bin.is_selected = ticked;
            app.issues.push(bin);
            let harness = window(app);
            assert!(harness.query_by_label_contains("can be undone").is_none());
            assert!(harness.query_by_label_contains(ADVANCED).is_some());
            assert_eq!(harness.query_by_label_contains(GONE).is_some(), ticked);
        }

        let mut app = easy_forecast_app();
        app.config.create_vss_before_repair = true;
        app.issues[1].is_selected = false;
        let harness = window(app);
        assert!(
            harness
                .query_by_label(
                    "A restore point is created first. \
                     It can undo changes to system files, settings and programs."
                )
                .is_some()
        );
        assert!(harness.query_by_label_contains(GONE).is_none());
    }

    /// #218: a simulation changes nothing, so it creates no restore point and
    /// needs no restart, whatever Settings say about restore points.
    #[test]
    fn a_simulation_promises_no_restore_point() {
        const SIMULATION: &str = "A simulation changes nothing and creates no restore point.";
        for restore_points in [true, false] {
            let mut app = scanned_app();
            app.config.create_vss_before_repair = restore_points;
            app.dry_run = true;
            let harness = window(app);
            assert!(
                harness
                    .query_by_label_contains("A restore point is created first")
                    .is_none()
            );
            assert!(harness.query_by_label_contains(SIMULATION).is_some());
        }

        let simulated = |dry_run: bool| {
            let mut app = easy_forecast_app();
            app.config.create_vss_before_repair = true;
            app.issues[0].requires_reboot = true;
            app.dry_run = dry_run;
            window(app)
        };
        let harness = simulated(true);
        assert!(harness.query_by_label(SIMULATION).is_some());
        assert!(
            harness
                .query_by_label_contains("restart afterwards")
                .is_none()
        );
        // A real repair of the same findings still says both.
        let harness = simulated(false);
        assert!(
            harness
                .query_by_label_contains("A restore point is created first")
                .is_some()
        );
        assert!(
            harness
                .query_by_label_contains("Windows needs a restart afterwards.")
                .is_some()
        );
    }

    /// Every finding whose repair deletes files counts as one, and a repair
    /// of the registry or a setting does not.
    #[test]
    fn every_repair_that_deletes_files_is_known_as_one() {
        use views::home::deletes_files;

        // Measured cleanups, as their modules raise them.
        for id in [
            "storage_temp_bloat",
            "wu_cache_bloat",
            "crash_stale_dumps",
            "sys_clean_delivery_optimization",
            "sys_clean_browser_cache",
            "sys_clean_setup_logs",
            "sys_clean_error_reporting",
            "sys_clean_shader_certs",
            "sys_clean_recycle_bin",
            "sys_clean_system_temp",
        ] {
            let cleanup = issue(id, id, Severity::Info).with_reclaimable_bytes(GB);
            assert!(deletes_files(&cleanup), "{id}");
        }
        // Those that cannot measure what they delete.
        for id in [
            "sys_clean_winsxs",
            "storage_icon_cache_bloated",
            crate::modules::devices::PRINT_QUEUE_STUCK,
        ] {
            assert!(deletes_files(&issue(id, id, Severity::Info)), "{id}");
        }
        for id in ["net_dns_failure", "pagefile_disabled", "reg_orphaned_run_x"] {
            assert!(!deletes_files(&issue(id, id, Severity::Warning)), "{id}");
        }
    }

    /// The next step should be impossible to miss.
    #[test]
    fn the_easy_buttons_are_big() {
        let easy = window(easy_forecast_app());
        let advanced = window(scanned_app());
        let normal = advanced.get_by_label("Scan again").rect().height();

        for label in ["Repair 2 problems", "Scan again"] {
            let height = easy.get_by_label(label).rect().height();
            assert!(
                height >= 44.0 && height > normal + 10.0,
                "{label} is {height} px tall, Advanced mode's buttons {normal} px"
            );
        }
    }

    /// Repair runs what the checks recommend; the rest is one line and one
    /// link away.
    #[test]
    fn easy_mode_counts_what_it_leaves_alone_and_links_to_it() {
        let mut app = easy_forecast_app();
        app.issues[1].is_selected = false;
        let mut harness = window(app);

        assert!(harness.query_by_label("Repair 1 problem").is_some());
        assert!(
            harness
                .query_by_label("Frees about 7.00 GB of disk space")
                .is_none(),
            "an unticked cleanup frees nothing"
        );
        assert!(
            harness
                .query_by_label("1 more needs your decision.")
                .is_some()
        );

        harness
            .get_by_label("Show details in Advanced mode (F7)")
            .click();
        harness.run();
        assert!(harness.state().config.advanced_mode);
    }

    /// A failed repair, a finding left alone and a check that gave up each
    /// said "Advanced mode (F7)" in its own line. The page says what
    /// happened and points there once.
    #[test]
    fn easy_mode_points_to_advanced_mode_once() {
        let mut app = easy_forecast_app();
        app.issues[0].fix_error = Some("access denied".to_string());
        app.issues[1].is_selected = false;
        let harness = window(app);

        for said in [
            "1 repair did not work.",
            "1 more needs your decision.",
            "Show details in Advanced mode (F7)",
        ] {
            assert!(
                harness.query_by_label(said).is_some(),
                "{said:?} is missing"
            );
        }
        assert!(harness.query_by_label_contains("Could not check").is_some());
        assert_eq!(harness.query_all_by_label_contains("(F7)").count(), 1);
    }

    #[test]
    fn easy_mode_with_nothing_repaired_automatically_offers_only_the_scan() {
        let mut app = easy_forecast_app();
        for issue in &mut app.issues {
            issue.is_selected = false;
        }
        let harness = window(app);

        assert!(
            harness
                .query_by_label("None of them is repaired automatically.")
                .is_some()
        );
        assert!(harness.query_by_label("What Repair does").is_none());
        assert!(harness.query_by_label("Scan again").is_some());
        assert!(
            harness
                .query_by_label("2 more need your decision.")
                .is_some()
        );
    }

    #[test]
    fn easy_mode_on_a_machine_never_scanned_offers_the_scan_and_nothing_else() {
        let harness = window(easy_fresh_app());

        assert!(
            harness
                .query_by_label("This PC has not been checked yet")
                .is_some()
        );
        assert!(harness.query_by_label("Scan now").is_some());
        assert!(
            harness
                .query_by_label_contains("What the scan checks")
                .is_none(),
            "the table of modules is Advanced mode's"
        );
        assert!(harness.query_by_label("Show log").is_none());
    }

    #[test]
    fn easy_mode_on_a_healthy_pc_says_so() {
        let mut app = easy_scanned_app();
        app.issues.clear();
        app.health_score = 100;
        for status in &mut app.module_statuses {
            status.3 = ModuleStatus::Passed;
        }
        let harness = window(app);

        assert!(harness.query_by_label("Your PC is in good shape").is_some());
        assert!(harness.query_by_label("Health 100 / 100").is_some());
        assert!(harness.query_by_label("Scan again").is_some());
    }

    /// A repair that found nothing to remove fixed nothing (#228): with
    /// nothing else repaired, the PC was in good shape all along.
    #[test]
    fn easy_mode_claims_no_fix_for_a_repair_with_nothing_to_remove() {
        let mut app = easy_scanned_app();
        app.issues.truncate(1);
        app.issues[0].record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
            "Windows keeps both packages.".to_string(),
        )));
        app.health_score = 100;
        let harness = window(app);

        assert!(harness.query_by_label("Your PC is in good shape").is_some());
        assert!(harness.query_by_label("All problems are fixed").is_none());
    }

    /// While a scan runs, Easy mode shows how far it got, not each module.
    #[test]
    fn a_running_scan_in_easy_mode_shows_progress_but_no_module_table() {
        let mut app = easy_scanned_app();
        app.is_scanning = true;
        app.scan_overall_progress = 40;
        let harness = window(app);

        assert!(harness.query_by_label("Checking your PC...").is_some());
        assert!(harness.query_by_label("Cancel").is_some());
        assert!(
            harness
                .query_by_label("This takes a minute or two. Nothing is changed.")
                .is_some()
        );
        assert!(
            harness
                .query_by_label("Failed - DISM returned 0x800f081f")
                .is_none()
        );
    }

    /// Easy mode repairing, with the running step started `seconds` ago and
    /// its tool at `percent`.
    fn easy_repairing(seconds: u64, percent: Option<f32>) -> Harness<'static, App> {
        let mut app = easy_scanned_app();
        app.is_fixing = true;
        app.total_to_fix = 8;
        app.fixed_count = 1;
        app.failed_count = 0;
        app.repair_step_since = Instant::now().checked_sub(Duration::from_secs(seconds));
        app.repair_step_percent = percent;
        window(app)
    }

    const PATIENCE: &str = "Don't worry, everything is fine. WinMedic needs some time to heal.";

    /// A step that takes minutes gets a word that this is normal, and how long
    /// it will take at the pace its tool reports.
    #[test]
    fn a_long_repair_in_easy_mode_says_all_is_well_and_how_long_it_takes() {
        let harness = easy_repairing(3 * 60, Some(30.0));
        assert!(harness.query_by_label(PATIENCE).is_some());
        assert!(
            harness
                .query_by_label("About 7 minutes left for this step.")
                .is_some()
        );
    }

    #[test]
    fn a_long_repair_without_progress_says_how_long_it_has_run() {
        let harness = easy_repairing(3 * 60, None);
        assert!(harness.query_by_label(PATIENCE).is_some());
        assert!(harness.query_by_label("Running for 3 minutes.").is_some());
    }

    /// Half a minute of a bar that hardly moves is where someone new to this
    /// starts to worry, so the word that all is well comes then. How long it
    /// takes comes later: there is no whole minute to count yet, and an
    /// estimate from DISM's first percent would be the number that frightens.
    #[test]
    fn a_repair_running_half_a_minute_says_all_is_well_and_no_time_yet() {
        for percent in [Some(2.0), None] {
            for seconds in [31, 60, 100] {
                let harness = easy_repairing(seconds, percent);
                assert!(
                    harness.query_by_label(PATIENCE).is_some(),
                    "nothing after {seconds} s"
                );
                for time in ["left for this step", "Running for"] {
                    assert!(
                        harness.query_by_label_contains(time).is_none(),
                        "{time:?} after {seconds} s at {percent:?}"
                    );
                }
            }
        }
    }

    /// Easy mode while a scan has run for `seconds` and waits for the checks
    /// named in `unfinished`.
    fn easy_scanning(seconds: u64, unfinished: &[&str]) -> Harness<'static, App> {
        let mut app = easy_fresh_app();
        app.is_scanning = true;
        app.scan_overall_progress = 99;
        app.scan_started_at = Instant::now().checked_sub(Duration::from_secs(seconds));
        for module in &mut app.module_progress_list {
            module.is_done = !unfinished.contains(&module.id.as_str());
        }
        sized_window(app, (window::MIN_SIZE.x, window::MIN_SIZE.y))
    }

    const STILL_CHECKING: &str =
        "All good, WinMedic is still checking. The last checks take the longest.";

    /// The bar stands at 99 % while the slowest check runs on. After half a
    /// minute the page says that this is normal, in its own words, and which
    /// check it is waiting for.
    #[test]
    fn a_scan_running_half_a_minute_says_all_is_well_and_what_it_waits_for() {
        let harness = easy_scanning(63, &["system_cleaner"]);
        assert!(harness.query_by_label(STILL_CHECKING).is_some());
        assert!(
            harness
                .query_by_label("Still running: System & Cache Cleaner.")
                .is_some()
        );
        assert!(
            harness.query_by_label(PATIENCE).is_none(),
            "the repair page's words are the repair page's"
        );
        // Under the Cancel button, which stays where the pointer is, and
        // inside the window Easy mode locks.
        let cancel = harness.get_by_label("Cancel").rect();
        let said = harness.get_by_label(STILL_CHECKING).rect();
        assert!(said.top() > cancel.bottom(), "{said:?} vs {cancel:?}");
        assert!(said.bottom() < window::MIN_SIZE.y - 30.0, "{said:?}");

        let two = easy_scanning(31, &["system_cleaner", "network"]);
        assert!(
            two.query_by_label_contains("Still running: ")
                .is_some_and(|line| format!("{line:?}").contains(" and ")),
            "two checks are named"
        );
        let many = easy_scanning(31, &["system_cleaner", "network", "storage"]);
        assert!(many.query_by_label("Still running: 3 checks.").is_some());
    }

    #[test]
    fn a_short_scan_needs_no_reassurance() {
        let harness = easy_scanning(20, &["system_cleaner"]);
        assert!(harness.query_by_label("Checking your PC...").is_some());
        assert!(harness.query_by_label(STILL_CHECKING).is_none());
        assert!(harness.query_by_label_contains("Still running").is_none());
    }

    /// The scan's time stays on the result page; its reassurance does not.
    #[test]
    fn a_finished_scan_shows_no_reassurance() {
        let mut app = easy_scanned_app();
        app.scan_duration = Some(Duration::from_secs(122));
        let harness = window(app);
        assert!(harness.query_by_label(STILL_CHECKING).is_none());
    }

    #[test]
    fn a_short_repair_needs_no_reassurance() {
        let harness = easy_repairing(20, Some(30.0));
        assert!(harness.query_by_label("Repairing...").is_some());
        assert!(harness.query_by_label(PATIENCE).is_none());
    }

    /// Once only restarts are left, that is the one thing the page asks for,
    /// once, and it offers to do it.
    #[test]
    fn easy_mode_asks_for_the_restart_once_and_offers_it() {
        let mut app = easy_scanned_app();
        for issue in &mut app.issues {
            issue.is_reboot_pending = true;
        }
        let mut harness = window(app);

        assert!(harness.query_by_label("Almost done").is_some());
        assert_eq!(
            harness
                .query_all_by_label_contains("Restart Windows to finish")
                .count(),
            1
        );

        harness.get_by_label("Restart now").click();
        harness.run();
        assert!(matches!(
            harness.state().pending_confirm,
            Some(ConfirmRequest::RestartRequired { .. })
        ));
    }

    fn with_update(mut app: App) -> App {
        app.available_update = Some(UpdateInfo {
            current_version: "0.5.2".to_string(),
            latest_version: "v0.5.3".to_string(),
            release_url: "https://github.com/SecretLUL/WinMedic/releases/tag/v0.5.3".to_string(),
            release_name: None,
            release_body: None,
            download: None,
        });
        app
    }

    /// Whether the window shows one of the update banner's quotes.
    fn shows_a_quote(harness: &Harness<'static, App>) -> bool {
        UPDATE_QUOTES
            .iter()
            .any(|quote| harness.query_by_label(quote).is_some())
    }

    /// Every quote comes once per round, in an order of its own.
    #[test]
    fn the_quotes_take_turns() {
        let mut order = shuffled(&RandomState::new());
        order.sort();
        assert_eq!(order, [0, 1, 2, 3, 4, 5]);
    }

    /// Whichever quote comes up, the facts and the button still fit next to
    /// it at the smallest window; they take a little over 400 pixels.
    #[test]
    fn every_quote_fits_the_smallest_window() {
        let mut harness = Harness::builder().build_ui_state(
            |ui, widths: &mut Vec<f32>| {
                *widths = UPDATE_QUOTES
                    .iter()
                    .map(|quote| {
                        ui.painter()
                            .layout_no_wrap(
                                quote.to_string(),
                                egui::FontId::proportional(15.0),
                                egui::Color32::WHITE,
                            )
                            .size()
                            .x
                    })
                    .collect();
            },
            Vec::new(),
        );
        theme::apply(&harness.ctx);
        harness.run_steps(2);
        let widest = harness.state().iter().copied().fold(0.0, f32::max);
        assert!(
            widest > 0.0 && widest < window::MIN_SIZE.x - 450.0,
            "{widest}"
        );
    }

    /// An update is announced across the top of either mode, not only in the
    /// status line, and the banner leads to the update dialog.
    #[test]
    fn an_available_update_gets_a_banner_that_opens_the_dialog() {
        for app in [with_update(scanned_app()), with_update(easy_scanned_app())] {
            let mut harness = window(app);
            assert!(shows_a_quote(&harness));
            assert!(
                harness
                    .query_by_label("WinMedic v0.5.3 is ready, you have v0.5.2.")
                    .is_some()
            );

            harness.get_by_label("Update now").click();
            harness.run_steps(2);
            assert!(matches!(
                harness.state().pending_confirm,
                Some(ConfirmRequest::UpdateAvailable { .. })
            ));
        }
    }

    /// "Remind me later" closes the dialog; the banner stays until the update
    /// is installed.
    #[test]
    fn the_banner_stays_after_remind_me_later() {
        let mut app = with_update(scanned_app());
        app.show_update_notice();
        app.dismiss_confirm();
        let harness = window(app);
        assert!(shows_a_quote(&harness));
        assert!(harness.query_by_label("Update now").is_some());
    }

    /// While an update is installed the banner says how far it is: the
    /// megabytes that arrived, with a bar, then the step. It said
    /// "Updating..." for as long as the download took.
    #[test]
    fn a_running_update_shows_how_far_it_is_in_the_banner() {
        const MB: u64 = 1024 * 1024;
        let updating = |download: Option<(u64, u64)>, step: Option<&str>| {
            let mut app = with_update(scanned_app());
            app.is_updating = true;
            app.update_download = download;
            app.update_step = step.map(str::to_string);
            window(app)
        };

        for (download, step, line) in [
            // Before the first bytes.
            (None, None, "Downloading WinMedic v0.5.3..."),
            (
                Some((4 * MB, 16 * MB)),
                Some("Downloading winmedic-v0.5.3.exe..."),
                "Downloading WinMedic v0.5.3: 4.0 MB of 16.0 MB",
            ),
            // A release that states no size.
            (
                Some((4 * MB, 0)),
                Some("Downloading winmedic-v0.5.3.exe..."),
                "Downloading WinMedic v0.5.3: 4.0 MB",
            ),
            // The download is complete: the step it is at.
            (
                Some((16 * MB, 16 * MB)),
                Some("Verifying the SHA256 checksum..."),
                "Verifying the SHA256 checksum...",
            ),
        ] {
            let harness = updating(download, step);
            assert!(
                harness.query_by_label(line).is_some(),
                "the banner does not say: {line}"
            );
            // A bar or the spinner, one of them, and no second download to
            // start.
            assert_eq!(
                harness.query_all_by_role(Role::ProgressIndicator).count(),
                1,
                "{line}"
            );
            assert!(harness.query_by_label("Update now").is_none(), "{line}");
            assert!(
                harness
                    .query_by_label("WinMedic v0.5.3 is ready, you have v0.5.2.")
                    .is_none(),
                "{line}"
            );
        }
    }

    /// A repair waiting for a restart: the banner says so in either mode and
    /// its button asks to restart.
    #[test]
    fn a_pending_restart_gets_a_banner_that_asks_to_restart() {
        for mut app in [scanned_app(), easy_scanned_app()] {
            app.issues[0].is_reboot_pending = true;
            let mut harness = window(app);
            assert!(
                harness
                    .query_by_label("Restart Windows to finish 1 repair.")
                    .is_some()
            );

            harness.get_by_label("Restart now").click();
            harness.run_steps(2);
            assert!(matches!(
                harness.state().pending_confirm,
                Some(ConfirmRequest::RestartRequired { .. })
            ));
        }
    }

    /// Windows' own pending restart, as the scan reports it.
    fn windows_restart() -> Issue {
        crate::modules::windows_updates::reboot_pending_finding("windows_updates", "evidence")
    }

    /// A repair that waits for the restart to finish.
    fn repair_waiting() -> Issue {
        let mut issue = issue(
            "pagefile_disabled",
            "Page file disabled on every drive",
            Severity::Warning,
        );
        issue.is_reboot_pending = true;
        issue.is_selected = false;
        issue
    }

    /// `old` written and read back the way the window reads its last scan.
    fn saved_and_loaded(old: Issue) -> Issue {
        static FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "winmedic_gui_restart_{}_{}.json",
            std::process::id(),
            FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        crate::app::ScanState::new(90, vec![old], Vec::new(), None)
            .save_to(&path)
            .unwrap();
        let loaded = crate::app::ScanState::load_from(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        loaded.issues.into_iter().next().unwrap()
    }

    /// Windows' own pending restart as 0.8.0 saved it once it had "repaired"
    /// it, read back the way the window reads its last scan.
    fn windows_restart_saved_by_0_8_0() -> Issue {
        let mut old = windows_restart();
        old.advice_only = false;
        old.is_reboot_pending = true;
        saved_and_loaded(old)
    }

    /// An overdue restart with Fast Startup off that 0.8.0 "repaired" - its
    /// repair changed nothing - reads back as advice: no banner asks to
    /// finish a repair, and its row has no tick box.
    #[test]
    fn an_overdue_restart_saved_as_repaired_asks_for_nothing() {
        let mut old = issue(
            crate::modules::clock_restart::RESTART_OVERDUE,
            "Windows has not restarted in 20 days",
            Severity::Info,
        )
        .with_requires_reboot(true);
        old.is_reboot_pending = true;
        old.is_selected = false;
        let mut app = scanned_app();
        app.issues.push(saved_and_loaded(old));

        let harness = window(app);
        assert!(harness.query_by_label("Restart now").is_none());
        assert!(harness.query_by_label("Advice").is_some());
    }

    const WINDOWS_WAITS: &str = "Windows is waiting for a restart to finish its updates.";

    /// What waits for the restart, what the banner says about it and what
    /// Easy mode says: (a) only Windows, (b) only a repair, (c) both, (d) a
    /// scan saved by 0.8.0.
    fn restart_cases() -> [(Vec<Issue>, &'static str, &'static str); 4] {
        const REPAIRS: &str = "Restart Windows to finish 1 repair.";
        const REPAIR: &str = "Restart Windows to finish the repair.";
        [
            (vec![windows_restart()], WINDOWS_WAITS, WINDOWS_WAITS),
            (vec![repair_waiting()], REPAIRS, REPAIR),
            (vec![windows_restart(), repair_waiting()], REPAIRS, REPAIR),
            (
                vec![windows_restart_saved_by_0_8_0()],
                WINDOWS_WAITS,
                WINDOWS_WAITS,
            ),
        ]
    }

    /// The banner counts repairs, and Windows' own pending restart is none,
    /// not even as 0.8.0 saved it.
    #[test]
    fn the_restart_banner_counts_only_repairs() {
        for (waiting, banner, _) in restart_cases() {
            let mut app = scanned_app();
            app.issues.extend(waiting);
            let harness = window(app);
            assert!(harness.query_by_label(banner).is_some(), "{banner}");
        }
    }

    /// Once only restarts are left, Easy mode asks for one, whoever waits for
    /// it, in words that fit, and only once.
    #[test]
    fn easy_mode_asks_for_the_restart_whoever_waits_for_it() {
        for (waiting, banner, sentence) in restart_cases() {
            let mut app = easy_scanned_app();
            for issue in &mut app.issues {
                issue.is_fixed = true;
            }
            app.issues.extend(waiting);
            let harness = window(app);
            assert!(
                harness.query_by_label("Almost done").is_some(),
                "{sentence}"
            );
            assert_eq!(
                harness.query_all_by_label(sentence).count(),
                1,
                "{sentence}"
            );
            if banner != sentence {
                assert!(harness.query_by_label(banner).is_none(), "{banner}");
            }
        }
    }

    /// The dialog names what the restart finishes and calls none of it a
    /// repair: Windows' own updates can be all there is.
    #[test]
    fn the_restart_dialog_names_what_waits_without_calling_it_a_repair() {
        for (waiting, _, _) in restart_cases() {
            let titles: Vec<String> = waiting.iter().map(|i| i.title.clone()).collect();
            let mut app = scanned_app();
            app.issues.extend(waiting);
            let mut harness = window(app);

            harness.get_by_label("Restart now").click();
            harness.run_steps(2);
            let request = harness.state().pending_confirm.clone();
            let Some(ConfirmRequest::RestartRequired { issues }) = &request else {
                panic!("expected the restart dialog, got {request:?}");
            };
            assert_eq!(issues, &titles);
            let body = request.as_ref().unwrap().body();
            assert_eq!(body[0], "Restarting Windows finishes:");
            assert!(
                !body.join(" ").to_lowercase().contains("repair"),
                "{body:?}"
            );
        }
    }

    /// Archived from its details, a finding leaves the list and the counter
    /// says so; Settings names it, and "Show again" brings it back.
    #[test]
    fn a_finding_archived_from_its_details_comes_back_from_settings() {
        let mut app = scanned_app();
        app.selected_filtered_index = 0;
        let mut harness = window(app);

        harness.get_by_label("Archive").click();
        harness.run_steps(2);
        assert!(harness.query_by_label("DNS cache full").is_none());
        assert!(
            harness
                .query_by_label_contains("selected for repair · 1 archived")
                .is_some()
        );

        harness.state_mut().active_tab = TAB_SETTINGS;
        harness.state_mut().open_settings_page(SettingsPage::Scans);
        harness.run_steps(2);
        assert!(harness.query_by_label("DNS cache full").is_some());
        harness.get_by_label("Show again").click();
        harness.run_steps(2);
        assert!(harness.query_by_label("Nothing archived.").is_some());
        assert_eq!(harness.state().issues.len(), 2);
        assert!(harness.state().archived_issues.is_empty());
    }

    /// A fixed finding has nothing to hide, and nothing is archived while a
    /// repair runs.
    #[test]
    fn archive_is_offered_for_open_findings_and_not_during_a_run() {
        use egui_kittest::kittest::NodeT;

        let mut app = scanned_app();
        app.issues[0].is_fixed = true;
        app.selected_filtered_index = 0;
        assert!(window(app).query_by_label("Archive").is_none());

        let mut app = scanned_app();
        app.selected_filtered_index = 0;
        app.is_fixing = true;
        let harness = window(app);
        assert!(
            harness
                .get_by_label("Archive")
                .accesskit_node()
                .is_disabled()
        );
    }

    #[test]
    fn settings_say_when_nothing_is_archived() {
        let harness = settings_window(scanned_app(), SettingsPage::Scans);
        assert!(harness.query_by_label("Nothing archived.").is_some());
    }

    /// Nowhere else either: Easy mode does not count it, and a repair of it
    /// that waits for a restart raises no banner.
    #[test]
    fn an_archived_finding_is_left_out_of_easy_mode_and_the_banner() {
        let mut app = easy_scanned_app();
        app.issues[0].is_reboot_pending = true;
        app.archive_issue(0);
        app.archive_issue(0);
        let harness = window(app);
        assert!(harness.query_by_label("Your PC is in good shape").is_some());
        assert!(harness.query_by_label_contains("Restart Windows").is_none());
    }

    /// Once a restart is all that is left, Easy mode's page is the prompt,
    /// and the banner would only say it twice. On the Settings tab the page
    /// shows something else, so the banner is back.
    #[test]
    fn easy_mode_asks_for_the_restart_on_the_page_or_in_the_banner() {
        let mut app = easy_scanned_app();
        for issue in &mut app.issues {
            issue.is_reboot_pending = true;
        }
        const BANNER: &str = "Restart Windows to finish 2 repairs.";
        let harness = window(app);
        assert!(harness.query_by_label("Almost done").is_some());
        assert!(harness.query_by_label(BANNER).is_none());

        let mut app = harness.into_state();
        app.active_tab = TAB_SETTINGS;
        assert!(window(app).query_by_label(BANNER).is_some());
    }

    #[test]
    fn no_update_no_banner() {
        let harness = window(scanned_app());
        assert!(!shows_a_quote(&harness));
    }

    /// Easy mode locks the window at its smallest size; the banner has to fit.
    #[test]
    fn the_banner_fits_the_smallest_window() {
        let size = (window::MIN_SIZE.x, window::MIN_SIZE.y);
        let harness = sized_window(with_update(easy_scanned_app()), size);
        let button = harness.get_by_label("Update now").rect();
        assert!(button.right() <= size.0, "{button:?}");
        assert!(harness.query_by_label("Help").is_some());
    }

    /// A button shows the key that presses it, and only where that key does
    /// what the button does. On Settings `U` restores a snapshot, so "Update
    /// now" shows no key there and is narrower by the cap.
    #[test]
    fn update_now_shows_its_key_only_where_the_key_opens_the_update() {
        let width = |tab: usize| {
            let mut app = with_update(scanned_app());
            app.active_tab = tab;
            window(app).get_by_label("Update now").rect().width()
        };
        let (home, settings) = (width(crate::app::TAB_HOME), width(TAB_SETTINGS));
        assert!(
            home > settings + 10.0,
            "no key cap on Scan & Repair: {home} vs {settings} on Settings"
        );
    }

    /// While a filter is set, Esc clears the filter before it stops a scan:
    /// "Cancel scan" shows Esc only when Esc cancels.
    #[test]
    fn cancel_scan_shows_esc_only_while_esc_cancels() {
        let width = |filter: Option<Severity>| {
            let mut app = scanned_app();
            app.is_scanning = true;
            app.severity_filter = filter;
            window(app).get_by_label("Cancel scan").rect().width()
        };
        let (plain, filtered) = (width(None), width(Some(Severity::Critical)));
        assert!(
            plain > filtered + 10.0,
            "no key cap without a filter: {plain} vs {filtered} with one"
        );
    }

    /// Where the user asked for it: top right, left of "Export report". It is
    /// named after where it goes, the way a BIOS labels the same key.
    #[test]
    fn the_mode_button_sits_left_of_export_report_and_switches_modes() {
        let mut harness = window(easy_fresh_app());

        let export = harness.get_by_label("Export report").rect();
        let mode = harness.get_by_label("Advanced mode").rect();
        assert!(
            mode.right() <= export.left() && (mode.center().y - export.center().y).abs() < 2.0,
            "the button is not beside Export report: {mode:?} vs {export:?}"
        );

        harness.get_by_label("Advanced mode").click();
        harness.run();
        assert!(harness.state().config.advanced_mode);
        assert!(harness.query_by_label("Show log").is_some());

        harness.get_by_label("Easy mode").click();
        harness.run();
        assert!(!harness.state().config.advanced_mode);
    }

    /// #269. The Esc that takes the caret out of the search box is egui's: it
    /// does not clear the filters as well. The next one is WinMedic's again.
    #[test]
    fn an_esc_that_leaves_the_search_box_does_nothing_else() {
        let mut app = scanned_app();
        app.severity_filter = Some(Severity::Critical);
        let mut harness = window_with_keys(app);

        harness.get_by_role(Role::TextInput).click();
        harness.run();
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert_eq!(
            harness.state().severity_filter,
            Some(Severity::Critical),
            "the filter stays"
        );

        harness.key_press(egui::Key::Escape);
        harness.run();
        assert_eq!(harness.state().severity_filter, None);
    }

    /// #269. In a dialog, Esc closes the dialog at once, also when its text
    /// field has the caret.
    #[test]
    fn esc_closes_a_dialog_whose_field_has_the_caret() {
        let mut app = scanned_app();
        app.active_tab = TAB_SETTINGS;
        app.select_setting(crate::config::SettingId::TempCleanThresholdMb);
        app.open_setting_input();
        let mut harness = window_with_keys(app);
        assert!(harness.state().setting_input.is_some());

        harness.key_press(egui::Key::Escape);
        harness.run();
        assert!(harness.state().setting_input.is_none());
    }

    /// Enter on a setting that takes a number opens its dialog. The dialog
    /// read the same Enter as "save" and closed in the frame it opened.
    #[test]
    fn enter_opens_the_number_dialog_and_a_second_enter_saves_it() {
        let mut app = scanned_app();
        app.active_tab = TAB_SETTINGS;
        app.select_setting(crate::config::SettingId::TempCleanThresholdMb);
        let mut harness = window_with_keys(app);

        harness.key_press(egui::Key::Enter);
        harness.run();
        assert!(
            harness.state().setting_input.is_some(),
            "the dialog is open: {:?}",
            harness.state().status_message
        );

        harness.key_press(egui::Key::Enter);
        harness.run();
        assert!(harness.state().setting_input.is_none());
        assert!(
            harness
                .state()
                .status_message
                .as_deref()
                .is_some_and(|message| message.starts_with("Setting ")),
            "{:?}",
            harness.state().status_message
        );
    }

    /// #269. A key held down is one press, unless holding it means "go on":
    /// F7 held does not flip the mode back and forth.
    #[test]
    fn a_held_key_is_passed_on_only_where_it_moves_through_a_list() {
        // egui itself tells a repeat from a press: a key that is down already.
        let down = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let mut harness = window_with_keys(scanned_app());
        let advanced = harness.state().config.advanced_mode;

        for _ in 0..4 {
            harness.event(down(egui::Key::F7));
            harness.run();
        }
        assert_ne!(
            harness.state().config.advanced_mode,
            advanced,
            "switched once, by the press"
        );

        let mut harness = window_with_keys(scanned_app());
        // Each one moves on; from the last finding that is back to the first.
        let mut at = harness.state().selected_filtered_index;
        for _ in 0..2 {
            harness.event(down(egui::Key::ArrowDown));
            harness.run();
            assert_ne!(harness.state().selected_filtered_index, at);
            at = harness.state().selected_filtered_index;
        }
    }

    /// The leftmost text `label` in the window: a finding's title in the list,
    /// not its copy in the detail pane.
    fn leftmost(harness: &Harness<'static, App>, label: &str) -> egui::Rect {
        harness
            .query_all_by_label(label)
            .map(|node| node.rect())
            .min_by(|a, b| a.min.x.total_cmp(&b.min.x))
            .unwrap_or_else(|| panic!("nothing is labelled {label:?}"))
    }

    /// End, PgDn and the arrow keys changed the detail pane and left the list
    /// where it was: Space then ticked a row nobody could see.
    #[test]
    fn the_findings_list_scrolls_to_the_row_the_keyboard_moved_to() {
        let mut app = scanned_app();
        app.issues = (0..60)
            .map(|n| {
                issue(
                    &format!("finding_{n}"),
                    &format!("Finding number {n:02}"),
                    Severity::Warning,
                )
            })
            .collect();
        let mut harness = window_with_keys(app);
        let in_window = |rect: egui::Rect| rect.top() >= 0.0 && rect.bottom() <= 900.0;
        assert!(in_window(leftmost(&harness, "Finding number 00")));
        assert!(!in_window(leftmost(&harness, "Finding number 59")));

        harness.key_press(egui::Key::End);
        harness.run();
        assert_eq!(harness.state().selected_filtered_index, 59);
        assert!(in_window(leftmost(&harness, "Finding number 59")));

        harness.key_press(egui::Key::Home);
        harness.run();
        assert!(in_window(leftmost(&harness, "Finding number 00")));
    }

    /// The same for the settings, at the smallest window size: the arrow
    /// keys walk every setting, and each is on screen when they reach it,
    /// which past the last of a page means the page was turned.
    #[test]
    fn the_settings_turn_to_the_row_the_keyboard_moved_to() {
        let mut app = scanned_app();
        app.active_tab = TAB_SETTINGS;
        app.select_setting(crate::config::SettingId::CreateVssBeforeRepair);
        let mut harness = window_with_keys_at(app, window::MIN_SIZE);
        let in_window = |rect: egui::Rect| rect.top() >= 0.0 && rect.bottom() <= window::MIN_SIZE.y;

        let mut walked = vec![0];
        for _ in 1..crate::config::AppConfig::SETTING_COUNT {
            harness.key_press(egui::Key::ArrowDown);
            harness.run();
            let index = harness.state().selected_setting_index;
            let label = harness.state().config.setting_row(index).unwrap().0;
            assert!(in_window(leftmost(&harness, label)), "{label} is not shown");
            walked.push(index);
        }
        walked.sort_unstable();
        walked.dedup();
        assert_eq!(walked.len(), crate::config::AppConfig::SETTING_COUNT);

        // PgDn and PgUp turn the pages, B goes to the backups and back.
        let page = harness.state().settings_page();
        harness.key_press(egui::Key::PageUp);
        harness.run();
        assert_ne!(harness.state().settings_page(), page);
        harness.key_press(egui::Key::PageDown);
        harness.run();
        assert_eq!(harness.state().settings_page(), page);
        harness.event(egui::Event::Text("b".to_string()));
        harness.run();
        assert_eq!(harness.state().settings_page(), SettingsPage::Undo);
        assert!(harness.query_by_label("Registry backups").is_some());
        harness.event(egui::Event::Text("b".to_string()));
        harness.run();
        assert_eq!(harness.state().settings_page(), page);
    }

    /// F7 types nothing, so it works from inside the search box too — and
    /// every other key still goes to the box while it has the caret.
    #[test]
    fn f7_switches_modes_even_while_typing_in_the_search_box() {
        let mut harness = window_with_keys(scanned_app());

        harness.get_by_role(Role::TextInput).click();
        harness.run();
        harness.event(egui::Event::Text("n".to_string()));
        harness.run();
        assert_eq!(harness.state().search_query, "n", "the letter was typed");
        assert!(
            harness.state().issues.iter().all(|i| i.is_selected),
            "and did not untick everything"
        );

        harness.key_press(egui::Key::F7);
        harness.run();
        assert!(!harness.state().config.advanced_mode);
        assert!(harness.query_by_role(Role::TextInput).is_none());

        // The box is gone, and with it the caret: shortcuts answer again.
        harness.event(egui::Event::Text("?".to_string()));
        harness.run();
        assert!(harness.state().show_help);
    }

    /// Easy mode before the first scan, behind page `page` of the
    /// introduction: what a first start draws.
    fn welcome_app(page: usize) -> App {
        let mut app = easy_fresh_app();
        app.welcome = Some(page);
        app
    }

    /// A first start says what WinMedic does, which two buttons do it and
    /// what can be left alone, before it shows the window that has them.
    #[test]
    fn the_introduction_says_what_winmedic_does_and_what_to_press() {
        let pages: [&[&str]; crate::app::welcome::PAGES] = [
            &[
                "Introduction, page 1 of 3",
                "Welcome to WinMedic",
                "WinMedic finds common Windows problems and repairs them.",
                "Next",
                "Skip",
            ],
            &[
                "Introduction, page 2 of 3",
                "Scan first, then repair",
                "Scan now",
                "Checks your PC for problems. A scan changes nothing.",
                "Repair",
                "Repairs what WinMedic can fix. A restore point is created first.",
                "Next",
                "Skip",
                "Back",
            ],
            &[
                "Introduction, page 3 of 3",
                "What you can leave alone",
                "Advanced mode (F7)",
                "Settings",
                "Help, at the top right, shows this introduction again.",
                "Get started",
                "Back",
            ],
        ];
        for (page, expected) in pages.iter().enumerate() {
            let harness = window(welcome_app(page));
            for label in *expected {
                assert!(
                    harness.query_by_label(label).is_some(),
                    "page {page} does not say {label:?}"
                );
            }
            // It takes the whole window: nothing is on offer that it has not
            // explained yet.
            for behind in [
                "Help",
                "Export report",
                "This PC has not been checked yet",
                "Ready",
            ] {
                assert!(
                    harness.query_by_label(behind).is_none(),
                    "page {page} draws {behind:?}"
                );
            }
            assert_eq!(
                harness.query_all_by_role(Role::Button).count(),
                [2, 3, 2][page],
                "page {page}"
            );
        }
        assert!(window(welcome_app(0)).query_by_label("Back").is_none());
    }

    /// Whoever has repaired Windows before leaves with one click, on a
    /// button as big as the one that reads on.
    #[test]
    fn skip_is_as_big_as_next_and_leaves_at_once() {
        let normal = window(scanned_app())
            .get_by_label("Scan again")
            .rect()
            .height();
        for page in 0..crate::app::welcome::PAGES - 1 {
            let mut harness = window(welcome_app(page));
            let next = harness.get_by_label("Next").rect();
            let skip = harness.get_by_label("Skip").rect();
            assert!(
                skip.height() >= 44.0 && skip.height() > normal + 10.0,
                "Skip is {} px tall",
                skip.height()
            );
            assert_eq!(skip.size(), next.size(), "page {page}");

            harness.get_by_label("Skip").click();
            harness.run();
            assert_eq!(harness.state().welcome, None);
            assert!(harness.query_by_label("Scan now").is_some());
            assert!(harness.query_by_label("Help").is_some());
        }
    }

    #[test]
    fn next_reads_through_the_introduction_and_into_the_window() {
        let mut harness = window(welcome_app(0));
        for (button, lands_on) in [
            ("Next", Some(1)),
            ("Next", Some(2)),
            ("Back", Some(1)),
            ("Next", Some(2)),
            ("Get started", None),
        ] {
            harness.get_by_label(button).click();
            harness.run();
            assert_eq!(harness.state().welcome, lands_on, "after {button}");
        }
        assert!(
            harness
                .query_by_label("This PC has not been checked yet")
                .is_some()
        );
        assert!(harness.query_by_label("Scan now").is_some());
    }

    /// Next is clicked from page to page without moving the pointer, so it
    /// stands in one place, and every page fits the window Easy mode locks.
    #[test]
    fn the_introduction_fits_the_smallest_window_and_its_buttons_stay_put() {
        let pages = crate::app::welcome::PAGES;
        for size in [
            (window::MIN_SIZE.x, window::MIN_SIZE.y),
            (960.0, 527.0),
            (1400.0, 900.0),
        ] {
            let mut stands_at: Option<egui::Rect> = None;
            for page in 0..pages {
                let harness = sized_window(welcome_app(page), size);
                let last = page + 1 == pages;
                let forward = harness
                    .get_by_label(if last { "Get started" } else { "Next" })
                    .rect();
                let mut buttons = vec![forward];
                if !last {
                    buttons.push(harness.get_by_label("Skip").rect());
                }
                for button in &buttons {
                    assert!(
                        button.top() >= 0.0
                            && button.bottom() <= size.1
                            && button.right() <= size.0,
                        "page {page} at {size:?}: a button is outside the window, {button:?}"
                    );
                }
                let first = *stands_at.get_or_insert(forward);
                assert!(
                    (first.min - forward.min).length() < 0.5 && first.size() == forward.size(),
                    "page {page} at {size:?}: the button moved from {first:?} to {forward:?}"
                );
            }
        }
    }

    /// Help shows the second page again, by which time the restore point may
    /// be switched off: the page promises what the next repair does.
    #[test]
    fn the_introduction_promises_a_restore_point_only_while_one_is_made() {
        let mut app = welcome_app(1);
        app.config.create_vss_before_repair = false;
        let harness = window(app);
        assert!(
            harness
                .query_by_label("Repairs what WinMedic can fix.")
                .is_some()
        );
        assert!(harness.query_by_label_contains("restore point").is_none());
    }

    #[test]
    fn help_brings_the_introduction_back() {
        let mut app = easy_fresh_app();
        app.show_help = true;
        let mut harness = window(app);
        harness.get_by_label("Show the introduction").click();
        harness.run();
        assert_eq!(harness.state().welcome, Some(0));
        assert!(!harness.state().show_help);
        assert!(harness.query_by_label("Welcome to WinMedic").is_some());
        assert!(harness.query_by_label("Keyboard shortcuts").is_none());
    }

    /// Enter reads on and Esc skips, through the window's own key handling.
    #[test]
    fn the_keyboard_reads_on_and_skips_the_introduction() {
        let mut harness = window_with_keys(welcome_app(0));
        harness.key_press(egui::Key::Enter);
        harness.run();
        assert_eq!(harness.state().welcome, Some(1));
        harness.event(egui::Event::Text("s".to_string()));
        harness.run();
        assert!(!harness.state().is_scanning, "no scan behind the page");
        assert_eq!(harness.state().welcome, Some(1));
        harness.key_press(egui::Key::Escape);
        harness.run();
        assert_eq!(harness.state().welcome, None);
    }

    /// Help lists the keys the current mode binds, and no others.
    #[test]
    fn help_lists_only_the_keys_the_current_mode_binds() {
        let mut app = easy_fresh_app();
        app.show_help = true;
        let harness = window(app);
        assert!(harness.query_by_label("F7").is_some());
        assert!(harness.query_by_label("Tick all or none").is_none());

        let mut app = fresh_app();
        app.show_help = true;
        let harness = window(app);
        assert!(harness.query_by_label("F7").is_some());
        assert!(harness.query_by_label("Tick all or none").is_some());
    }

    /// An empty list has to say why it is empty once the user has filtered
    /// everything away.
    #[test]
    fn filtering_everything_away_says_so() {
        let mut app = scanned_app();
        app.search_query = "nothing matches this".to_string();

        let harness = window(app);
        assert!(
            harness
                .query_by_label_contains("Nothing matches the current filters.")
                .is_some()
        );
    }

    /// `app` at the start after WinMedic crashed: the crash Windows logged in
    /// the fixture, found a day later.
    fn crashed(mut app: App) -> App {
        use chrono::TimeZone;
        let events = crate::utils::event_xml::parse_events(&crate::utils::decode::decode_output(
            include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin"),
        ));
        app.offer_crashes(
            &[],
            &events,
            chrono::Utc
                .with_ymd_and_hms(2026, 10, 13, 22, 0, 0)
                .unwrap(),
        );
        app
    }

    const CRASH_BANNER: &str = "WinMedic ran into an error of its own last time.";

    /// The crash is offered in both modes, and gone once dismissed.
    #[test]
    fn a_crash_is_offered_in_a_banner_until_dismissed() {
        for fixture in FIXTURES {
            let mut harness = window(crashed(fixture()));
            assert!(harness.query_by_label(CRASH_BANNER).is_some());
            harness.get_by_label("Dismiss").click();
            harness.run_steps(2);
            assert!(harness.query_by_label(CRASH_BANNER).is_none());
        }
    }

    /// "Send report" first shows what would go out; Esc closes it again,
    /// sends nothing and leaves the offer standing.
    #[test]
    fn send_report_shows_the_report_before_anything_is_sent() {
        let mut harness = window_with_keys(crashed(scanned_app()));
        harness.get_by_label("Send report").click();
        harness.run_steps(2);
        assert!(harness.query_by_label("Send a crash report").is_some());
        assert!(
            harness
                .state()
                .crash_report
                .as_ref()
                .is_some_and(|report| report.preview().contains("winmedic.exe+0x1035"))
        );

        harness.key_press(egui::Key::Escape);
        harness.run_steps(2);
        assert!(harness.state().crash_report.is_none());
        assert!(harness.state().crash_offer.is_some());
        assert!(harness.query_by_label(CRASH_BANNER).is_some());
    }
}
