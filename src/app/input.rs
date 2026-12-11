//! Key dispatch.
//!
//! This lived in `main.rs` before, which put the single largest piece of
//! interaction logic in the binary target — where no integration test can reach
//! it, because the test suite links against the library. It is the same code,
//! moved somewhere it can be exercised.
//!
//! Dispatch is layered, and the order matters: a pending confirmation swallows
//! everything, then the introduction, then the help overlay, and only then
//! the normal bindings.
//!
//! Text entry is deliberately absent from that list. It used to be a layer of
//! its own, because a terminal has no text fields and the search box and the
//! numeric setting editor had to be assembled a keystroke at a time. The window
//! has real fields bound to the same state, and while one of them holds focus
//! the front end sends nothing here at all.

use super::state::App;
use super::{TAB_HOME, TAB_SETTINGS};
use crate::engine::issue::Severity;

/// A keystroke, expressed independently of any UI toolkit.
///
/// Dispatch used to take `crossterm::event::KeyCode` directly, which made this
/// module — the single largest piece of interaction logic in the crate — a
/// dependent of whichever library happened to be drawing the screen. It is the
/// only thing in `app` that ever was. Naming the keys ourselves keeps the
/// dispatch table and its tests intact across a change of front end; the front
/// end's job is to translate its own key events into these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    /// Shift+Tab.
    BackTab,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    /// Switches between Easy and Advanced mode, as it does in a BIOS setup
    /// screen.
    F7,
    /// Everything the front end recognises but this table does not bind.
    ///
    /// Mapping the unbound keys onto one variant rather than dropping them at
    /// the front end keeps "this key does nothing" a statement the dispatch
    /// table makes, and therefore one a test can check.
    Unbound,
}

/// How far Page Up and Page Down move the triage selection.
///
/// The terminal build derived this from the height of the visible list. A
/// window resizes freely, so a fixed step is both simpler and steadier: the
/// same keypress moves the same distance whatever the user has done to the
/// window.
const PAGE_STEP: usize = 10;

/// Whether `code` drives a control that only Advanced mode draws: the ticks,
/// the list cursor, the filters and the simulation switch.
///
/// Easy mode leaves those keys inert. Bound, they would change what the page
/// does without anything on it showing why — one stray `n` would untick every
/// finding and leave the Repair button greyed out for no visible reason.
fn needs_advanced_mode(app: &App, code: Key) -> bool {
    let on_home = app.active_tab == TAB_HOME;
    match code {
        Key::Char('a' | 'A' | 'n' | 'N') => true,
        // Never enable simulation in Easy mode, but allow turning it back off
        // if it was left enabled after switching from Advanced mode.
        Key::Char('d' | 'D') => !app.dry_run,
        Key::Char(
            ' ' | '/' | 'c' | 'C' | 'w' | 'W' | 'i' | 'I' | 'm' | 'M' | 'x' | 'X' | 'j' | 'k',
        )
        | Key::Enter
        | Key::Up
        | Key::Down
        | Key::PageUp
        | Key::PageDown
        | Key::Home
        | Key::End => on_home,
        _ => false,
    }
}

pub fn handle_key(app: &mut App, code: Key) {
    // A pending confirmation swallows every other key. Only `y` answers yes:
    // Enter and `j` also move through the list, and the restart dialog runs
    // `shutdown /r /t 0` the moment it is confirmed.
    if app.pending_confirm.is_some() {
        match code {
            Key::Char('y') | Key::Char('Y') => app.confirm_pending_action(),
            Key::Char('n') | Key::Char('N') | Key::Esc => app.dismiss_confirm(),
            _ => {}
        }
        return;
    }

    // The introduction takes the whole window, so every key that drives what
    // it covers is inert: a stray `s` would start a scan behind it.
    if app.overlays.welcome.is_some() {
        match code {
            Key::Enter | Key::Right => app.welcome_next(),
            Key::Left | Key::Backspace => app.welcome_back(),
            Key::Esc => app.close_welcome(),
            _ => {}
        }
        return;
    }

    // The crash report on screen swallows keys too: sending takes a click.
    if app.overlays.crash_report.is_some() {
        if code == Key::Esc {
            app.close_crash_report();
        }
        return;
    }

    // "Show what is sent" lies over the question and over Settings.
    if app.usage.preview.is_some() {
        if code == Key::Esc {
            app.close_usage_preview();
        }
        return;
    }

    // The question about usage data takes the whole window too. Esc leaves
    // it unanswered, which is a no; a yes takes a click on Yes.
    if app.usage.question {
        if code == Key::Esc {
            app.answer_usage_question(false);
        }
        return;
    }

    // A pending setting numeric input modal owns its own TextEdit in the GUI;
    // swallow shortcuts so keys cannot leak behind it, and let Esc cancel.
    if app.overlays.setting_input.is_some() {
        if code == Key::Esc {
            app.cancel_setting_input();
        }
        return;
    }

    if app.overlays.show_help {
        match code {
            Key::Char('?') | Key::Esc | Key::Char('q') | Key::Char('Q') => {
                app.overlays.show_help = false;
            }
            _ => {}
        }
        return;
    }

    if !app.config.advanced_mode && needs_advanced_mode(app, code) {
        return;
    }

    match code {
        Key::Char('q') | Key::Char('Q') => app.request_quit(),
        Key::Char('?') => app.overlays.show_help = true,
        Key::F7 => app.toggle_advanced_mode(),

        Key::Char('1') => app.goto_tab(TAB_HOME),
        Key::Char('2') => app.goto_tab(TAB_SETTINGS),

        Key::Tab => app.next_tab(),
        Key::BackTab => app.prev_tab(),

        Key::Char('s') | Key::Char('S') => app.start_scan(),
        Key::Char('r') | Key::Char('R') => {
            if app.active_tab == TAB_SETTINGS {
                app.load_safety_data();
                app.refresh_restore_points();
            } else {
                app.start_scan();
            }
        }

        // Hands the arrow keys to the backup list and back, so one tab can carry
        // both the settings list and the rollback target selection.
        Key::Char('b') | Key::Char('B') if app.active_tab == TAB_SETTINGS => {
            app.toggle_safety_focus();
        }

        Key::Char('d') | Key::Char('D') => app.toggle_dry_run(),

        Key::Char('f') | Key::Char('F') => {
            if app.active_tab == TAB_HOME {
                app.start_repairs();
            } else {
                app.goto_tab(TAB_HOME);
            }
        }

        // Only where the ticks are drawn. From Settings a stray `a` ticked
        // every finding, the ones that start unticked on purpose included,
        // and `n`, which also answers the dialogs Settings raises, unticked
        // them all: nothing on that page showed it, and it was saved.
        Key::Char('a') | Key::Char('A') if app.active_tab == TAB_HOME => app.select_all_issues(),
        Key::Char('n') | Key::Char('N') if app.active_tab == TAB_HOME => app.deselect_all_issues(),

        Key::Char('u') | Key::Char('U') => {
            if app.active_tab == TAB_SETTINGS {
                app.request_rollback();
            } else {
                // Opens the parked "update available" notice, if there is one.
                app.show_update_notice();
            }
        }

        Key::Char('e') | Key::Char('E') => match app.export_report() {
            Ok(path) => {
                app.status_message = Some(format!("Report exported: {}", path.display()));
            }
            Err(err) => {
                app.status_message = Some(err);
            }
        },

        // Enter and Space edit settings, so they stay inert while the backup
        // list holds focus — there is nothing on that side to toggle, and
        // silently editing the hidden selection would be worse than doing
        // nothing.
        Key::Enter => match app.active_tab {
            TAB_HOME => app.toggle_selected_issue(),
            TAB_SETTINGS if !app.backups_focused() => app.open_setting_input(),
            _ => {}
        },

        Key::Char(' ') => match app.active_tab {
            TAB_HOME => app.toggle_selected_issue(),
            TAB_SETTINGS if !app.backups_focused() => app.toggle_current_setting(),
            _ => {}
        },

        // The scan and repair logs used to be scrolled from here. They are
        // scroll areas now, which the mouse wheel and their own scrollbars
        // drive, so there is nothing left for these keys to move.
        Key::Up | Key::Char('k') => match app.active_tab {
            TAB_HOME => app.prev_issue(),
            TAB_SETTINGS if app.backups_focused() => app.prev_backup(),
            TAB_SETTINGS => app.prev_setting(),
            _ => {}
        },
        Key::Down | Key::Char('j') => match app.active_tab {
            TAB_HOME => app.next_issue(),
            TAB_SETTINGS if app.backups_focused() => app.next_backup(),
            TAB_SETTINGS => app.next_setting(),
            _ => {}
        },

        // Jumping through the triage list, on the other hand, is still ours.
        // The list is a scroll area too, but the mouse only moves the viewport;
        // these keys move the selection, which is what Enter and Space act on.
        Key::PageUp if app.active_tab == TAB_HOME => app.page_up_issue(PAGE_STEP),
        Key::PageDown if app.active_tab == TAB_HOME => app.page_down_issue(PAGE_STEP),
        // On Settings there is no long list to jump through, and the same
        // keys turn its pages.
        Key::PageUp if app.active_tab == TAB_SETTINGS => app.prev_settings_page(),
        Key::PageDown if app.active_tab == TAB_SETTINGS => app.next_settings_page(),
        Key::Home if app.active_tab == TAB_HOME => app.first_issue(),
        Key::End if app.active_tab == TAB_HOME => app.last_issue(),

        Key::Char('/') if app.active_tab == TAB_HOME => app.overlays.focus_search = true,
        Key::Char('c') | Key::Char('C') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Critical);
        }
        Key::Char('w') | Key::Char('W') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Warning);
        }
        Key::Char('i') | Key::Char('I') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Info);
        }
        Key::Char('m') | Key::Char('M') if app.active_tab == TAB_HOME => {
            app.cycle_module_filter();
        }
        Key::Char('x') | Key::Char('X') if app.active_tab == TAB_HOME => {
            app.clear_filters();
        }

        Key::Left | Key::Char('h') => app.prev_tab(),
        Key::Right | Key::Char('l') => app.next_tab(),

        Key::Char('+') | Key::Char('=') | Key::Char(']')
            if app.active_tab == TAB_SETTINGS && !app.backups_focused() =>
        {
            app.adjust_current_setting(true);
        }
        Key::Char('-') | Key::Char('_') | Key::Char('[')
            if app.active_tab == TAB_SETTINGS && !app.backups_focused() =>
        {
            app.adjust_current_setting(false);
        }

        // Esc unwinds one layer at a time: filters, then backup focus, then a
        // running operation, then the settings view itself. Easy mode draws
        // no filters, so there it has none to clear.
        Key::Esc => {
            if app.active_tab == TAB_HOME && app.config.advanced_mode && app.has_active_filters() {
                app.clear_filters();
            } else if app.active_tab == TAB_SETTINGS && app.backups_focused() {
                app.toggle_safety_focus();
            } else if !app.cancel_current_operation() && app.active_tab != TAB_HOME {
                app.goto_tab(TAB_HOME);
            }
        }

        _ => {}
    }
}

#[cfg(test)]
#[path = "input_tests.rs"]
mod tests;
