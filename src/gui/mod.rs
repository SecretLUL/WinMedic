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
    if let Some(page) = app.overlays.welcome {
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
    if app.usage.question {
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
    if app.scan.is_scanning {
        // The next scan's notes start folded.
        ui.data_mut(|data| data.remove::<bool>(not_checked_details_id()));
    }
    let mut not_checked = !app.scan.is_scanning && !app.scan.not_checked.is_empty();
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
    let mut crashed = app.overlays.crash_offer.is_some();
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
                app.overlays.show_help = true;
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
    match app.update.download {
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
            .update
            .step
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
    if let [only] = app.scan.not_checked.as_slice() {
        ui.label(line(only.note.clone()));
        return;
    }

    // The checks in the order they reported.
    let mut checks: Vec<&str> = Vec::new();
    for unchecked in &app.scan.not_checked {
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
                for unchecked in app.scan.not_checked.iter().filter(|n| n.module_id == check) {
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
    #[cfg(test)]
    pub(crate) fn from_app(app: App) -> Self {
        Self {
            app,
            last_poll: Instant::now(),
            window: window::WindowLock::default(),
            taskbar: taskbar::Taskbar::inert(),
        }
    }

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
            if self.app.is_busy() || self.app.is_updating || self.app.safety.restore_points_loading
            {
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
mod tests;
