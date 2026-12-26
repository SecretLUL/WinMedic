//! Toolkit-neutral keyboard shortcut dispatch.

use super::state::{ActiveModalKind, App};
use super::{TAB_HOME, TAB_SETTINGS};
use crate::engine::issue::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    F7,
    Unbound,
}

const PAGE_STEP: usize = 10;

// Keep Advanced-only triage shortcuts inert in Easy mode so hidden state never changes silently.
fn needs_advanced_mode(app: &App, code: Key) -> bool {
    let on_home = app.active_tab == TAB_HOME;
    match code {
        Key::Char('a' | 'A' | 'n' | 'N') => true,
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

fn handle_modal_key(app: &mut App, modal: ActiveModalKind, code: Key) {
    match (modal, code) {
        // Only `y` confirms destructive actions; Enter/j also navigate lists.
        (ActiveModalKind::Confirm, Key::Char('y' | 'Y')) => app.confirm_pending_action(),
        (ActiveModalKind::Confirm, Key::Char('n' | 'N') | Key::Esc) => app.dismiss_confirm(),
        (ActiveModalKind::CrashReport, Key::Esc) => app.close_crash_report(),
        (ActiveModalKind::UsagePreview, Key::Esc) => app.close_usage_preview(),
        (ActiveModalKind::UsageConsent, Key::Esc) => app.answer_usage_question(false),
        (ActiveModalKind::SettingInput, Key::Esc) => app.cancel_setting_input(),
        (ActiveModalKind::Help, Key::Char('?' | 'q' | 'Q') | Key::Esc) => app.close_help(),
        _ => {}
    }
}

pub fn handle_key(app: &mut App, code: Key) {
    if let Some(modal) = app.active_modal_kind() {
        handle_modal_key(app, modal, code);
        return;
    }
    if !app.config.advanced_mode && needs_advanced_mode(app, code) {
        return;
    }
    match code {
        Key::Char('q' | 'Q') => app.request_quit(),
        Key::Char('?') => app.open_help(),
        Key::F7 => app.toggle_advanced_mode(),
        Key::Char('1') => app.goto_tab(TAB_HOME),
        Key::Char('2') => app.goto_tab(TAB_SETTINGS),
        Key::Tab => app.next_tab(),
        Key::BackTab => app.prev_tab(),
        Key::Char('s' | 'S') => app.start_scan(),
        Key::Char('r' | 'R') => {
            if app.active_tab == TAB_SETTINGS {
                app.load_safety_data();
                app.refresh_restore_points();
            } else {
                app.start_scan();
            }
        }
        Key::Char('b' | 'B') if app.active_tab == TAB_SETTINGS => app.toggle_safety_focus(),
        Key::Char('d' | 'D') => app.toggle_dry_run(),
        Key::Char('f' | 'F') => {
            if app.active_tab == TAB_HOME {
                app.start_repairs();
            } else {
                app.goto_tab(TAB_HOME);
            }
        }
        Key::Char('a' | 'A') if app.active_tab == TAB_HOME => app.select_all_issues(),
        Key::Char('n' | 'N') if app.active_tab == TAB_HOME => app.deselect_all_issues(),
        Key::Char('u' | 'U') => {
            if app.active_tab == TAB_SETTINGS {
                app.request_rollback();
            } else {
                app.show_update_notice();
            }
        }
        Key::Char('e' | 'E') => app.export_report_with_notice(),
        Key::Char('p' | 'P') => {
            let _ = app.copy_for_ai();
        }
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
        Key::PageUp if app.active_tab == TAB_HOME => app.page_up_issue(PAGE_STEP),
        Key::PageDown if app.active_tab == TAB_HOME => app.page_down_issue(PAGE_STEP),
        Key::PageUp if app.active_tab == TAB_SETTINGS => app.prev_settings_page(),
        Key::PageDown if app.active_tab == TAB_SETTINGS => app.next_settings_page(),
        Key::Home if app.active_tab == TAB_HOME => app.first_issue(),
        Key::End if app.active_tab == TAB_HOME => app.last_issue(),
        Key::Char('/') if app.active_tab == TAB_HOME => app.request_search_focus(),
        Key::Char('c' | 'C') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Critical)
        }
        Key::Char('w' | 'W') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Warning)
        }
        Key::Char('i' | 'I') if app.active_tab == TAB_HOME => {
            app.toggle_severity_filter(Severity::Info)
        }
        Key::Char('m' | 'M') if app.active_tab == TAB_HOME => app.cycle_module_filter(),
        Key::Char('x' | 'X') if app.active_tab == TAB_HOME => app.clear_filters(),
        Key::Char('+' | '=' | ']') if app.active_tab == TAB_SETTINGS && !app.backups_focused() => {
            app.adjust_current_setting(true);
        }
        Key::Char('-' | '_' | '[') if app.active_tab == TAB_SETTINGS && !app.backups_focused() => {
            app.adjust_current_setting(false);
        }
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
