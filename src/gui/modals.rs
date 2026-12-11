//! The overlays, stacked in the order the terminal front end stacked them.
//!
//! Precedence matters and is not cosmetic: a pending confirmation is a question
//! about the machine that must be answered before anything else happens, so it
//! outranks the crash report on screen, which outranks a setting being edited,
//! which in turn outranks the help sheet. [`crate::app::input`] enforces
//! exactly the same order for the keyboard.

use crate::app::{App, ConfirmRequest};
use crate::gui::{motion, theme};
use eframe::egui::{self, RichText};

pub fn show(ctx: &egui::Context, app: &mut App) {
    let overlay = if app.pending_confirm.is_some() {
        Some(Overlay::Confirm)
    } else if app.overlays.crash_report.is_some() {
        Some(Overlay::CrashReport)
    } else if app.usage.preview.is_some() {
        Some(Overlay::UsagePreview)
    } else if app.overlays.setting_input.is_some() {
        Some(Overlay::SettingInput)
    } else if app.overlays.show_help {
        Some(Overlay::Help)
    } else {
        None
    };
    // Asked in every frame, with or without an overlay, so that the next one
    // to open is known as a change. `arrived` is how far it has opened.
    let arrived = motion::since_change(
        ctx,
        egui::Id::unique("winmedic_overlay"),
        egui::Id::unique(overlay),
        motion::NORMAL,
    );
    match overlay {
        Some(Overlay::Confirm) => confirm(ctx, app, arrived),
        Some(Overlay::CrashReport) => crash_report(ctx, app, arrived),
        Some(Overlay::UsagePreview) => usage_preview(ctx, app, arrived),
        Some(Overlay::SettingInput) => setting_input(ctx, app, arrived),
        Some(Overlay::Help) => help(ctx, app, arrived),
        None => {}
    }
}

#[derive(Debug, Clone, Copy, Hash)]
enum Overlay {
    Confirm,
    CrashReport,
    UsagePreview,
    SettingInput,
    Help,
}

/// The frame every overlay shares: modal, centred, not resizable.
///
/// It opens the way a Windows 11 dialog does: egui fades it in, and it
/// settles from a little larger into its size as `arrived` goes to 1.
fn modal_window(ctx: &egui::Context, title: &str, arrived: f32) -> egui::Modal {
    let id = egui::Id::unique(title);
    ctx.set_transform_layer(
        egui::LayerId::new(egui::Order::Foreground, id),
        motion::settling(ctx, arrived),
    );
    egui::Modal::new(id)
}

fn confirm(ctx: &egui::Context, app: &mut App, arrived: f32) {
    let Some(request) = app.pending_confirm.as_ref() else {
        return;
    };

    // Cloned out of `app` before the closure, which needs `app` mutably in
    // order to answer the question the request is asking.
    let title = request.title();
    let confirm_label = request.confirm_label();
    let dismiss_label = request.dismiss_label();
    // Red like the button that asked, so the dialog does not make taking
    // WinMedic off the PC look like the step everyone takes.
    let removes = matches!(request, ConfirmRequest::Remove);
    let body = app.confirm_body().unwrap_or_default();

    let mut confirmed = false;
    let mut dismissed = false;

    modal_window(ctx, title, arrived).show(ctx, |ui| {
        ui.set_max_width(560.0);
        ui.label(theme::heading(ui, title, 15.0));
        ui.add_space(8.0);

        ui.spacing_mut().item_spacing.y = 2.0;
        for line in &body {
            if line.is_empty() {
                ui.add_space(6.0);
            } else {
                ui.label(line);
            }
        }
        ui.spacing_mut().item_spacing.y = 5.0;

        ui.add_space(8.0);
        ui.separator();

        ui.horizontal(|ui| {
            let confirm = if removes {
                theme::danger_button(ui, confirm_label)
            } else {
                theme::primary_button(
                    ui,
                    true,
                    RichText::new(confirm_label),
                    None,
                    egui::Vec2::ZERO,
                )
            };
            if confirm.clicked() {
                confirmed = true;
            }
            if ui.button(dismiss_label).clicked() {
                dismissed = true;
            }
        });
    });

    if confirmed {
        app.confirm_pending_action();
    } else if dismissed {
        app.dismiss_confirm();
    }
}

/// What a crash report will say, shown before anything leaves the PC (#236).
fn crash_report(ctx: &egui::Context, app: &mut App, arrived: f32) {
    let Some(report) = app.overlays.crash_report.as_ref() else {
        return;
    };
    let preview = report.preview();
    let earlier = app
        .overlays
        .crash_offer
        .as_ref()
        .map_or(0, |offer| offer.earlier);

    let mut send = false;
    let mut save = false;
    let mut close = false;

    modal_window(ctx, "Send a crash report", arrived).show(ctx, |ui| {
        ui.set_max_width(640.0);
        ui.label(theme::heading(ui, "Send a crash report", 15.0));
        ui.add_space(8.0);
        ui.label(
            "It becomes a public issue on GitHub. Your user name, your computer's name and your user folder are replaced.",
        );
        if earlier > 0 {
            ui.label(format!(
                "This is the newest of {} crashes; the crash logs are in %APPDATA%\\WinMedic\\logs.",
                earlier + 1
            ));
        }
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(280.0)
            .show(ui, |ui| {
                let mut text = preview.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
            });
        ui.add_space(8.0);
        ui.separator();
        ui.horizontal(|ui| {
            if theme::primary_button(
                ui,
                true,
                RichText::new("Open on GitHub"),
                None,
                egui::Vec2::ZERO,
            )
                .clicked()
            {
                send = true;
            }
            if ui.button("Save to file").clicked() {
                save = true;
            }
            if ui.button("Close").clicked() {
                close = true;
            }
        });
    });

    if send {
        if let Some(text) = app.send_crash_report() {
            ctx.copy_text(text);
        }
    } else if save {
        app.save_crash_report();
    } else if close {
        app.close_crash_report();
    }
}

/// "Show what is sent": a usage report as the sender is handed it.
fn usage_preview(ctx: &egui::Context, app: &mut App, arrived: f32) {
    let Some(report) = app.usage.preview.clone() else {
        return;
    };
    let mut close = false;

    modal_window(ctx, "What is sent", arrived).show(ctx, |ui| {
        ui.set_max_width(560.0);
        ui.label(theme::heading(ui, "What is sent", 15.0));
        ui.add_space(8.0);
        ui.label(
            "This is the whole report of a scan, with the numbers of your last scan (zero before the first). A repair sends the same with its own counts: repaired and failed, per check.",
        );
        ui.label(theme::muted(
            "Every report that was sent is also written to usage-data.log in the log folder.",
        ));
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(300.0)
            .show(ui, |ui| {
                let mut text = report.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
            });
        ui.add_space(8.0);
        ui.separator();
        if ui.button("Close").clicked() {
            close = true;
        }
    });

    if close {
        app.close_usage_preview();
    }
}

fn setting_input(ctx: &egui::Context, app: &mut App, arrived: f32) {
    let mut submitted = false;
    let mut cancelled = false;

    // Held across the closure so the text field can write straight into the
    // buffer `submit_setting_input` validates.
    let Some(input) = app.overlays.setting_input.as_mut() else {
        return;
    };
    let title = input.setting_name.clone();
    let unit = input.unit.clone();
    let min = input.min_value;
    let max = input.max_value;
    let error = input.error_msg.clone();

    modal_window(ctx, "Edit setting", arrived).show(ctx, |ui| {
        ui.set_max_width(420.0);
        ui.label(theme::heading(ui, &title, 15.0));
        ui.label(theme::muted(format!("Allowed: {min}–{max} {unit}")));
        ui.add_space(6.0);

        let field = ui.add(
            egui::TextEdit::singleline(&mut input.buffer)
                .desired_width(f32::INFINITY)
                .hint_text("Enter a number"),
        );
        // Opening the dialog should put the caret in the field, the way the
        // terminal front end put every keystroke there.
        if field.changed() {
            input.error_msg = None;
        }
        // Enter saves when it was typed into the field, which gives up the
        // caret on it. Any Enter in the frame counted before: the one that
        // opened this dialog from the settings list was still there, so the
        // dialog saved the value it opened with and was never seen.
        let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        field.request_focus();

        if let Some(message) = error.as_deref() {
            ui.add_space(4.0);
            ui.colored_label(theme::palette(ui).red, message);
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let save =
                theme::primary_button(ui, true, RichText::new("Save"), None, egui::Vec2::ZERO);
            if save.clicked() || entered {
                submitted = true;
            }
            if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                cancelled = true;
            }
        });
    });

    if submitted {
        app.submit_setting_input();
    } else if cancelled {
        app.cancel_setting_input();
    }
}

fn help(ctx: &egui::Context, app: &mut App, arrived: f32) {
    let mut close = false;
    let mut introduction = false;

    modal_window(ctx, "Keyboard shortcuts", arrived).show(ctx, |ui| {
        ui.set_max_width(520.0);
        ui.label(theme::heading(ui, "Keyboard shortcuts", 15.0));
        ui.label(theme::muted(
            "Every action below is also a button in the window; these are the shortcuts.",
        ));
        ui.add_space(8.0);

        // Easy mode leaves the keys for the controls it does not draw inert,
        // so listing them there would promise something that does not happen.
        let advanced = app.config.advanced_mode;
        egui::Grid::new("shortcuts")
            .num_columns(2)
            .striped(true)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                for (keys, description, advanced_only) in SHORTCUTS {
                    if *advanced_only && !advanced {
                        continue;
                    }
                    ui.label(RichText::new(*keys).strong());
                    ui.label(*description);
                    ui.end_row();
                }
            });
        if !advanced {
            ui.add_space(4.0);
            ui.label(theme::muted(
                "Advanced mode (F7) adds the keys for ticking, filtering and simulating.",
            ));
        }

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Close").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                close = true;
            }
            if ui
                .button("Show the introduction")
                .on_hover_text("What WinMedic does and which buttons you need")
                .clicked()
            {
                introduction = true;
            }
        });
    });

    if introduction {
        app.open_welcome();
    } else if close {
        app.overlays.show_help = false;
    }
}

/// Key, what it does, and whether only Advanced mode binds it.
const SHORTCUTS: &[(&str, &str, bool)] = &[
    ("S", "Scan this PC", false),
    ("F", "Repair the ticked findings", false),
    ("F7", "Switch between Easy and Advanced mode", false),
    ("D", "Simulate only: show what a repair would do", true),
    (
        "Space / Enter",
        "Tick or untick the highlighted finding",
        true,
    ),
    ("A / N", "Tick all or none", true),
    ("Up / Down", "Move through the findings", true),
    ("/", "Search the findings", true),
    (
        "C / W / I",
        "Show only critical, warning or info findings",
        true,
    ),
    ("M / X", "Cycle the module filter, clear all filters", true),
    ("1 / 2", "Scan & Repair, Settings", false),
    ("E", "Export an HTML report", false),
    ("U", "Roll back a registry backup (Settings)", false),
    ("PgUp / PgDn", "Settings: the page before, the next", false),
    ("B", "Settings: to the registry backups and back", false),
    (
        "Esc",
        "Unwind: filters, then focus, then a running operation",
        false,
    ),
    ("Q", "Quit", false),
];

#[cfg(test)]
mod tests {
    /// #251: `ctx.copy_text` reaches Windows only through arboard, which
    /// eframe's `clipboard` feature brings. Built without it, egui copies
    /// into a clipboard of its own: "The crash log is on the clipboard" was
    /// shown while Windows still held whatever the user had copied before.
    #[test]
    fn the_windows_clipboard_is_built_in() {
        let manifest = include_str!("../../Cargo.toml");
        let eframe = manifest
            .split("\neframe = ")
            .nth(1)
            .and_then(|rest| rest.split(']').next())
            .expect("eframe's features");
        assert!(eframe.contains("\"clipboard\""), "{eframe}");
        assert!(
            include_str!("../../Cargo.lock").contains("name = \"arboard\""),
            "no clipboard backend in Cargo.lock"
        );
    }
}
