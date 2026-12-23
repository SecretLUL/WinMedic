//! Read-only modal view-model projection driven strictly by [`App::active_modal`].

use crate::app::{ActiveModal, App, ConfirmRequest, TAB_SETTINGS};
use crate::gui::bridge::{UiModels, sync_vec_model};
use crate::gui::{ModalState, ShortcutRow};
use slint::{ModelRc, SharedString};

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

/// Project the active modal (if any) from read-only [`App`] into Slint's
/// [`ModalState`], updating `models.help_shortcuts` in place.
pub fn build_state(app: &App, models: &UiModels) -> ModalState {
    let consent = app.usage_consent();
    let mut state = ModalState {
        active_modal: MODAL_NONE,
        confirm_title: SharedString::new(),
        confirm_body: SharedString::new(),
        confirm_label: SharedString::new(),
        dismiss_label: SharedString::new(),
        confirm_is_danger: false,
        crash_earlier_note: SharedString::new(),
        crash_preview: SharedString::new(),
        usage_preview_text: SharedString::new(),
        first_start: consent.is_some_and(|c| c.is_first_start),
        first_start_updates_checked: consent.is_none_or(|c| c.updates_checked),
        first_start_show_usage: app.offers_usage_data(),
        usage_where_it_goes: SharedString::new(),
        usage_consent_checked: consent.is_some_and(|c| c.consent_checked),
        usage_from_settings: app.active_tab == TAB_SETTINGS,
        input_title: SharedString::new(),
        input_range_hint: SharedString::new(),
        input_buffer: SharedString::new(),
        input_error: SharedString::new(),
        help_advanced: app.config.advanced_mode,
        help_shortcuts: ModelRc::default(),
    };
    let mut help_rows: Vec<ShortcutRow> = Vec::new();

    match app.active_modal() {
        None => {}
        Some(ActiveModal::Confirm(confirm)) => {
            state.active_modal = MODAL_CONFIRM;
            state.confirm_title = confirm.request.title().into();
            state.confirm_label = confirm.request.confirm_label().into();
            state.dismiss_label = confirm.request.dismiss_label().into();
            state.confirm_is_danger = matches!(confirm.request, ConfirmRequest::Remove);
            state.confirm_body = make_paths_breakable(&confirm.body.join("\n")).into();
        }
        Some(ActiveModal::CrashReport(report)) => {
            state.active_modal = MODAL_CRASH_REPORT;
            state.crash_preview = report.preview().into();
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
        Some(ActiveModal::UsagePreview(text)) => {
            state.active_modal = MODAL_USAGE_PREVIEW;
            state.usage_preview_text = text.into();
        }
        Some(ActiveModal::UsageConsent(consent)) => {
            state.active_modal = MODAL_USAGE_CONSENT;
            if let Some(receiver) = app.usage.receiver {
                state.usage_where_it_goes = receiver.where_it_goes.into();
            }
            state.first_start = consent.is_first_start;
            state.first_start_updates_checked = consent.updates_checked;
            state.first_start_show_usage = app.offers_usage_data();
            state.usage_consent_checked = consent.consent_checked;
        }
        Some(ActiveModal::SettingInput(input)) => {
            state.active_modal = MODAL_SETTING_INPUT;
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
        Some(ActiveModal::Help) => {
            state.active_modal = MODAL_HELP;
            let advanced = app.config.advanced_mode;
            help_rows = SHORTCUTS
                .iter()
                .filter(|(_, _, mode)| mode.is_none_or(|mode| mode == advanced))
                .map(|(keys, desc, _)| ShortcutRow {
                    keys: (*keys).into(),
                    description: (*desc).into(),
                })
                .collect();
        }
    }

    state.help_shortcuts = sync_vec_model(&models.help_shortcuts, &help_rows);
    state
}

/// Copy text through `app.host` and update `app.status_message` with
/// `success_message` (or the error message on failure).
pub fn copy_to_clipboard_for_app(app: &mut App, text: &str, success_message: &str) {
    app.status_message = Some(match app.host.copy_to_clipboard(text) {
        Ok(()) => success_message.to_string(),
        Err(err) => format!("Could not copy to clipboard: {err}"),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ActiveModalKind;
    use crate::app::crash_offer::CrashOffer;
    use crate::app::host::RecordingHost;
    use crate::config::SettingId;
    use crate::utils::crash_report::Crash;
    use slint::Model;

    fn dummy_crash_offer() -> CrashOffer {
        CrashOffer {
            crash: Crash {
                when: chrono::Utc::now(),
                summary: "panic in test".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                windows: Some("Windows 11".into()),
                mode: Some("gui".into()),
                log: "stack trace".into(),
            },
            earlier: 0,
        }
    }

    #[test]
    fn modal_precedence_stack_is_strictly_ordered() {
        let models = UiModels::default();
        let mut app = App::new();
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);
        app.open_help();
        app.select_setting(SettingId::TempCleanThresholdMb);
        app.open_setting_input();
        app.open_usage_question();
        app.open_usage_preview();
        app.overlays.crash_offer = Some(dummy_crash_offer());
        app.open_crash_report();
        app.open_confirm(ConfirmRequest::Remove);

        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::Confirm));
        let s1 = build_state(&app, &models);
        assert_eq!(s1.active_modal, MODAL_CONFIRM);
        assert!(s1.confirm_is_danger && !s1.confirm_body.is_empty());

        app.dismiss_confirm();
        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::CrashReport));
        assert_eq!(build_state(&app, &models).active_modal, MODAL_CRASH_REPORT);

        app.close_crash_report();
        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::UsagePreview));
        let s3 = build_state(&app, &models);
        assert_eq!(s3.active_modal, MODAL_USAGE_PREVIEW);
        assert!(!s3.usage_preview_text.is_empty());

        app.close_usage_preview();
        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::UsageConsent));
        let s4 = build_state(&app, &models);
        assert_eq!(s4.active_modal, MODAL_USAGE_CONSENT);
        assert!(s4.usage_consent_checked && !app.config.share_usage_data);

        app.answer_usage_question(false);
        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::SettingInput));
        let s5 = build_state(&app, &models);
        assert_eq!(s5.active_modal, MODAL_SETTING_INPUT);
        assert_eq!(s5.input_buffer.as_str(), "500");

        app.cancel_setting_input();
        assert_eq!(app.active_modal_kind(), Some(ActiveModalKind::Help));
        assert_eq!(build_state(&app, &models).active_modal, MODAL_HELP);

        app.close_help();
        assert_eq!(app.active_modal_kind(), None);
        assert_eq!(build_state(&app, &models).active_modal, MODAL_NONE);
    }

    #[test]
    fn help_shortcuts_clipboard_seam_and_path_wrapping_invariants() {
        let models = UiModels::default();
        let host = RecordingHost::shared();
        let mut app = App::with_host(host.clone());
        app.open_help();
        app.config.advanced_mode = false;
        let easy_count = build_state(&app, &models).help_shortcuts.row_count();
        app.config.advanced_mode = true;
        assert!(build_state(&app, &models).help_shortcuts.row_count() > easy_count);

        copy_to_clipboard_for_app(&mut app, r#"{"event":"scan"}"#, "Copied JSON.");
        assert_eq!(host.copied_texts(), vec![r#"{"event":"scan"}"#.to_string()]);
        assert!(app.status_message.is_some());

        let wrapped = make_paths_breakable(r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic");
        assert!(wrapped.contains("\\\u{200b}Users\\\u{200b}AMMAR-PC"));
        assert_eq!(
            wrapped.replace('\u{200b}', ""),
            r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic"
        );
    }
}
