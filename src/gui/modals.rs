//! Modal view-model projection in strict precedence order:
//! `Confirm` > `CrashReport` > `UsagePreview` > `UsageConsent` > `SettingInput` > `Help`,
//! plus an inert-by-default OS clipboard seam.

use crate::app::{App, ConfirmRequest, TAB_SETTINGS};
use crate::gui::{ModalState, ShortcutRow};
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Active modal identifiers mirrored in `ui/modals.slint`.
pub const MODAL_NONE: i32 = 0;
pub const MODAL_CONFIRM: i32 = 1;
pub const MODAL_CRASH_REPORT: i32 = 2;
pub const MODAL_USAGE_PREVIEW: i32 = 3;
pub const MODAL_USAGE_CONSENT: i32 = 4;
pub const MODAL_SETTING_INPUT: i32 = 5;
pub const MODAL_HELP: i32 = 6;

/// Key, description, and the one mode the row is for, `true` for Advanced and
/// `None` for both.
pub const SHORTCUTS: &[(&str, &str, Option<bool>)] = &[
    ("S", "Scan this PC", None),
    ("F", "Repair the recommended problems", Some(false)),
    ("F", "Repair the selected findings", Some(true)),
    ("F7", "Switch between Easy and Advanced mode", None),
    (
        "D",
        "Simulate only: show what a repair would do",
        Some(true),
    ),
    (
        "Space / Enter",
        "Select or deselect the highlighted finding",
        Some(true),
    ),
    ("A / N", "Select all or none", Some(true)),
    ("Up / Down", "Move through the findings", Some(true)),
    ("/", "Search the findings", Some(true)),
    (
        "C / W / I",
        "Show only critical, warning or info findings",
        Some(true),
    ),
    (
        "M / X",
        "Cycle the module filter, clear all filters",
        Some(true),
    ),
    ("L", "Show or hide the scan and repair logs", Some(true)),
    ("1 / 2", "Go to Scan & Repair or Settings", None),
    ("E", "Export an HTML report", None),
    ("P", "Copy a redacted diagnostic summary for AI", None),
    ("U", "Settings: restore the selected registry backup", None),
    ("PgUp / PgDn", "Settings: previous or next page", None),
    (
        "B",
        "Settings: choose a registry backup with the arrow keys",
        None,
    ),
    ("Esc", "Cancel a running scan or repair", Some(false)),
    (
        "Esc",
        "Clear the filters, then cancel a running scan or repair",
        Some(true),
    ),
    ("Q", "Quit", None),
];

/// Insert a zero-width space (`U+200B`) after path separators (`\`, `/`) so
/// long Windows file paths wrap cleanly across lines inside narrow modal
/// scroll views instead of overflowing horizontally.
fn make_paths_breakable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        out.push(ch);
        if matches!(ch, '\\' | '/') {
            out.push('\u{200b}');
        }
    }
    out
}

/// Project the active modal (if any) from [`App`] into Slint's [`ModalState`].
pub fn build_state(app: &mut App) -> ModalState {
    let active_modal = if app.pending_confirm.is_some() {
        MODAL_CONFIRM
    } else if app.overlays.crash_report.is_some() {
        MODAL_CRASH_REPORT
    } else if app.usage.preview.is_some() {
        MODAL_USAGE_PREVIEW
    } else if app.usage.question {
        MODAL_USAGE_CONSENT
    } else if app.overlays.setting_input.is_some() {
        MODAL_SETTING_INPUT
    } else if app.overlays.show_help {
        MODAL_HELP
    } else {
        MODAL_NONE
    };

    let mut state = ModalState {
        active_modal,
        confirm_title: SharedString::new(),
        confirm_body: SharedString::new(),
        confirm_label: SharedString::new(),
        dismiss_label: SharedString::new(),
        confirm_is_danger: false,
        crash_earlier_note: SharedString::new(),
        crash_preview: SharedString::new(),
        usage_preview_text: SharedString::new(),
        first_start: app.usage.is_first_start,
        first_start_updates_checked: app.usage.updates_checked,
        first_start_show_usage: app.offers_usage_data(),
        usage_where_it_goes: SharedString::new(),
        usage_consent_checked: app.usage.consent_checked,
        usage_from_settings: app.active_tab == TAB_SETTINGS,
        input_title: SharedString::new(),
        input_range_hint: SharedString::new(),
        input_buffer: SharedString::new(),
        input_error: SharedString::new(),
        help_advanced: app.config.advanced_mode,
        help_shortcuts: ModelRc::default(),
    };

    match active_modal {
        MODAL_CONFIRM => {
            if let Some(req) = app.pending_confirm.as_ref() {
                state.confirm_title = req.title().into();
                state.confirm_label = req.confirm_label().into();
                state.dismiss_label = req.dismiss_label().into();
                state.confirm_is_danger = matches!(req, ConfirmRequest::Remove);
            }
            if let Some(body) = app.confirm_body() {
                state.confirm_body = make_paths_breakable(&body.join("\n")).into();
            }
        }
        MODAL_CRASH_REPORT => {
            if let Some(report) = app.overlays.crash_report.as_ref() {
                state.crash_preview = report.preview().into();
            }
            let earlier = app
                .overlays
                .crash_offer
                .as_ref()
                .map_or(0, |offer| offer.earlier);
            if earlier > 0 {
                state.crash_earlier_note = format!(
                    "This is the newest of {} crashes; the crash logs are in %ProgramData%\\WinMedic\\logs.",
                    earlier + 1
                )
                .into();
            }
        }
        MODAL_USAGE_PREVIEW => {
            if let Some(text) = app.usage.preview.as_deref() {
                state.usage_preview_text = text.into();
            }
        }
        MODAL_USAGE_CONSENT => {
            if let Some(receiver) = app.usage.receiver {
                state.usage_where_it_goes = receiver.where_it_goes.into();
            }
            state.first_start = app.usage.is_first_start;
            state.first_start_updates_checked = app.usage.updates_checked;
            state.first_start_show_usage = app.offers_usage_data();
            state.usage_consent_checked = app.usage.consent_checked;
        }
        MODAL_SETTING_INPUT => {
            if let Some(input) = app.overlays.setting_input.as_ref() {
                state.input_title = input.setting_name.clone().into();
                state.input_range_hint = format!(
                    "Allowed: {}–{} {}",
                    input.min_value, input.max_value, input.unit
                )
                .into();
                state.input_buffer = input.buffer.clone().into();
                if let Some(err) = input.error_msg.as_deref() {
                    state.input_error = err.into();
                }
            }
        }
        MODAL_HELP => {
            let advanced = app.config.advanced_mode;
            let rows: Vec<ShortcutRow> = SHORTCUTS
                .iter()
                .filter(|(_, _, mode)| mode.is_none_or(|mode| mode == advanced))
                .map(|(keys, desc, _)| ShortcutRow {
                    keys: (*keys).into(),
                    description: (*desc).into(),
                })
                .collect();
            state.help_shortcuts = ModelRc::from(Rc::new(VecModel::from(rows)));
        }
        _ => {}
    }

    state
}

// ------------------------------------------------------------ Clipboard Seam

/// Process-wide opt-in for real OS clipboard writes.
///
/// Always `false` by default so unit tests, integration tests, and off-screen
/// rendering harnesses NEVER overwrite the maintainer's desktop clipboard.
/// Only the live desktop front end (`gui::run_native`) enables this alongside
/// `App::enable_real_system_actions()`.
static REAL_CLIPBOARD_ENABLED: AtomicBool = AtomicBool::new(false);

/// Seam for writing UTF-8 text to the OS clipboard.
pub trait ClipboardWriter {
    fn write_text(&self, text: &str) -> Result<(), String>;
}

/// Inert default clipboard writer that accepts all writes without touching OS state.
#[derive(Debug, Default, Clone, Copy)]
pub struct InertClipboard;

impl ClipboardWriter for InertClipboard {
    fn write_text(&self, _text: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Real Win32 clipboard writer (`CF_UNICODETEXT`), intended strictly for live
/// desktop runs where real system actions have been enabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClipboard;

impl ClipboardWriter for SystemClipboard {
    fn write_text(&self, text: &str) -> Result<(), String> {
        crate::app::confirm::write_win32_clipboard(text)
    }
}

/// Opt into real Win32 clipboard writes for the current process.
///
/// Must only be called from the live desktop entrypoint (`gui::run_native`)
/// alongside `App::enable_real_system_actions()`.
pub fn enable_real_clipboard() {
    REAL_CLIPBOARD_ENABLED.store(true, Ordering::Release);
}

/// Whether real OS clipboard writes have been explicitly enabled.
pub fn real_clipboard_enabled() -> bool {
    REAL_CLIPBOARD_ENABLED.load(Ordering::Acquire)
}

/// Write text through an explicit [`ClipboardWriter`] implementation.
pub fn copy_to_clipboard_with(writer: &dyn ClipboardWriter, text: &str) -> Result<(), String> {
    writer.write_text(text)
}

/// Write UTF-8 text to the clipboard using the active seam: inert by default,
/// and only invoking [`SystemClipboard`] when [`enable_real_clipboard`] was
/// explicitly called by the live desktop front end.
pub fn copy_to_clipboard(text: &str) {
    if real_clipboard_enabled() {
        let _ = copy_to_clipboard_with(&SystemClipboard, text);
    } else {
        let _ = copy_to_clipboard_with(&InertClipboard, text);
    }
}

/// Copy text using an explicit writer and update `app.status_message` with
/// `success_message` (or the error message on failure).
pub fn copy_to_clipboard_for_app(
    app: &mut App,
    writer: &dyn ClipboardWriter,
    text: &str,
    success_message: &str,
) {
    app.status_message = Some(match copy_to_clipboard_with(writer, text) {
        Ok(()) => success_message.to_string(),
        Err(err) => format!("Could not copy to clipboard: {err}"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::SettingInput;
    use crate::config::SettingId;
    use crate::utils::crash_report::{Crash, Identity, Report};
    use slint::Model;
    use std::cell::RefCell;

    struct RecordingClipboard(RefCell<Vec<String>>);

    impl ClipboardWriter for RecordingClipboard {
        fn write_text(&self, text: &str) -> Result<(), String> {
            self.0.borrow_mut().push(text.to_string());
            Ok(())
        }
    }

    fn dummy_crash_report() -> Report {
        let crash = Crash {
            when: chrono::Utc::now(),
            summary: "panic in test".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            windows: Some("Windows 11".into()),
            mode: Some("gui".into()),
            log: "stack trace".into(),
        };
        Report::of(&crash, &Identity::of_this_pc(), "Windows 11")
    }

    #[test]
    fn modal_precedence_stack_is_strictly_ordered() {
        let mut app = App::new();
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        app.overlays.show_help = true;
        app.overlays.setting_input = Some(SettingInput {
            setting_id: SettingId::TempCleanThresholdMb,
            setting_name: "Cleanup threshold".into(),
            unit: "MB".into(),
            min_value: 0,
            max_value: 1000,
            buffer: "500".into(),
            error_msg: None,
        });
        app.open_usage_question();
        app.open_usage_preview();
        app.overlays.crash_report = Some(dummy_crash_report());
        app.pending_confirm = Some(ConfirmRequest::Remove);

        let s1 = build_state(&mut app);
        assert_eq!(s1.active_modal, MODAL_CONFIRM);
        assert!(s1.confirm_is_danger);

        app.pending_confirm = None;
        assert_eq!(build_state(&mut app).active_modal, MODAL_CRASH_REPORT);

        app.overlays.crash_report = None;
        let s3 = build_state(&mut app);
        assert_eq!(s3.active_modal, MODAL_USAGE_PREVIEW);
        assert!(!s3.usage_preview_text.is_empty());

        app.usage.preview = None;
        let s4 = build_state(&mut app);
        assert_eq!(s4.active_modal, MODAL_USAGE_CONSENT);
        assert!(s4.usage_consent_checked && !app.config.share_usage_data);

        app.usage.question = false;
        let s5 = build_state(&mut app);
        assert_eq!(s5.active_modal, MODAL_SETTING_INPUT);
        assert_eq!(s5.input_buffer.as_str(), "500");

        app.overlays.setting_input = None;
        assert_eq!(build_state(&mut app).active_modal, MODAL_HELP);

        app.overlays.show_help = false;
        assert_eq!(build_state(&mut app).active_modal, MODAL_NONE);
    }

    #[test]
    fn help_shortcuts_clipboard_seam_and_path_wrapping_invariants() {
        let mut app = App::new();
        app.overlays.show_help = true;
        app.config.advanced_mode = false;
        let easy_count = build_state(&mut app).help_shortcuts.row_count();
        app.config.advanced_mode = true;
        assert!(build_state(&mut app).help_shortcuts.row_count() > easy_count);

        assert!(!real_clipboard_enabled());
        copy_to_clipboard("never-written-to-os-clipboard");
        assert!(InertClipboard.write_text("noop").is_ok());

        let recorder = RecordingClipboard(RefCell::new(Vec::new()));
        copy_to_clipboard_for_app(&mut app, &recorder, r#"{"event":"scan"}"#, "Copied JSON.");
        assert_eq!(
            recorder.0.borrow().as_slice(),
            &[r#"{"event":"scan"}"#.to_string()]
        );
        assert!(app.status_message.is_some());

        let wrapped = make_paths_breakable(r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic");
        assert!(wrapped.contains("\\\u{200b}Users\\\u{200b}AMMAR-PC"));
        assert_eq!(
            wrapped.replace('\u{200b}', ""),
            r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic"
        );
    }
}
