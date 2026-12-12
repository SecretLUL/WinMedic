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

/// Key, description, and whether only Advanced mode binds it.
pub const SHORTCUTS: &[(&str, &str, bool)] = &[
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
    ("L", "Show or hide live scan and repair logs", true),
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
                    "This is the newest of {} crashes; the crash logs are in %APPDATA%\\WinMedic\\logs.",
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
                .filter(|(_, _, adv_only)| !*adv_only || advanced)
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
        write_win32_clipboard(text)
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

fn write_win32_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

        // CF_UNICODETEXT = 13
        const CF_UNICODETEXT: u32 = 13;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();

        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("Windows clipboard is currently busy.".to_string());
            }
            let _ = EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if hmem.is_null() {
                let _ = CloseClipboard();
                return Err("Could not allocate clipboard memory.".to_string());
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err("Could not lock clipboard memory.".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            let _ = GlobalUnlock(hmem);
            let placed = SetClipboardData(CF_UNICODETEXT, hmem);
            if placed.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err("Could not place text on the clipboard.".to_string());
            }
            let _ = CloseClipboard();
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Err("Clipboard is only supported on Windows.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::SettingInput;
    use crate::config::SettingId;
    use crate::utils::crash_report::{Crash, Identity, Report};
    use slint::Model;
    use std::cell::RefCell;

    struct RecordingClipboard {
        writes: RefCell<Vec<String>>,
    }

    impl RecordingClipboard {
        fn new() -> Self {
            Self {
                writes: RefCell::new(Vec::new()),
            }
        }
    }

    impl ClipboardWriter for RecordingClipboard {
        fn write_text(&self, text: &str) -> Result<(), String> {
            self.writes.borrow_mut().push(text.to_string());
            Ok(())
        }
    }

    fn dummy_crash_report() -> Report {
        let crash = Crash {
            when: chrono::Utc::now(),
            summary: "panic in test".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            windows: Some("Windows 11".to_string()),
            mode: Some("gui".to_string()),
            log: "stack trace".to_string(),
        };
        Report::of(&crash, &Identity::of_this_pc(), "Windows 11")
    }

    #[test]
    fn modal_precedence_stack_is_strictly_ordered() {
        let mut app = App::new();
        app.usage.receiver = Some(crate::app::usage::tests::RECEIVER);

        // Activate ALL 6 modals simultaneously.
        app.overlays.show_help = true;
        app.overlays.setting_input = Some(SettingInput {
            setting_id: SettingId::TempCleanThresholdMb,
            setting_name: "Temp file threshold".to_string(),
            unit: "MB".to_string(),
            min_value: 0,
            max_value: 1000,
            buffer: "500".to_string(),
            error_msg: None,
        });
        app.open_usage_question();
        app.open_usage_preview();
        app.overlays.crash_report = Some(dummy_crash_report());
        app.pending_confirm = Some(ConfirmRequest::Remove);

        // 1. Confirm wins over everything and sets danger flag for Remove.
        let s1 = build_state(&mut app);
        assert_eq!(s1.active_modal, MODAL_CONFIRM);
        assert!(s1.confirm_is_danger);

        // 2. CrashReport wins once Confirm is cleared.
        app.pending_confirm = None;
        let s2 = build_state(&mut app);
        assert_eq!(s2.active_modal, MODAL_CRASH_REPORT);
        assert!(s2.crash_preview.contains("panic in test"));

        // 3. UsagePreview wins once CrashReport is cleared.
        app.overlays.crash_report = None;
        let s3 = build_state(&mut app);
        assert_eq!(s3.active_modal, MODAL_USAGE_PREVIEW);
        assert!(!s3.usage_preview_text.is_empty());

        // 4. UsageConsent wins once UsagePreview is cleared.
        app.usage.preview = None;
        let s4 = build_state(&mut app);
        assert_eq!(s4.active_modal, MODAL_USAGE_CONSENT);
        assert!(s4.usage_consent_checked);
        assert!(!app.config.share_usage_data);

        // 5. SettingInput wins once UsageConsent is cleared.
        app.usage.question = false;
        let s5 = build_state(&mut app);
        assert_eq!(s5.active_modal, MODAL_SETTING_INPUT);
        assert_eq!(s5.input_buffer.as_str(), "500");

        // 6. Help wins once SettingInput is cleared.
        app.overlays.setting_input = None;
        let s6 = build_state(&mut app);
        assert_eq!(s6.active_modal, MODAL_HELP);

        // 0. None once Help is cleared.
        app.overlays.show_help = false;
        let s0 = build_state(&mut app);
        assert_eq!(s0.active_modal, MODAL_NONE);
    }

    #[test]
    fn help_shortcuts_hide_advanced_keys_in_easy_mode_and_have_no_welcome_entry() {
        let mut app = App::new();
        app.overlays.show_help = true;
        app.config.advanced_mode = false;
        let easy = build_state(&mut app);
        let easy_count = easy.help_shortcuts.row_count();

        app.config.advanced_mode = true;
        let advanced = build_state(&mut app);
        let adv_count = advanced.help_shortcuts.row_count();

        assert!(adv_count > easy_count);
        for i in 0..adv_count {
            let row = advanced.help_shortcuts.row_data(i).unwrap();
            let lower = row.description.to_lowercase();
            assert!(!lower.contains("welcome") && !lower.contains("introduction"));
        }
    }

    #[test]
    fn clipboard_seam_is_inert_by_default_and_never_touches_os_clipboard() {
        assert!(
            !real_clipboard_enabled(),
            "real clipboard MUST stay disabled by default in tests"
        );
        // Safe to invoke directly: routes to InertClipboard.
        copy_to_clipboard("never-written-to-os-clipboard");
        assert!(InertClipboard.write_text("noop").is_ok());

        // Explicit writer seam captures text cleanly and updates App status.
        let mut app = App::new();
        let recorder = RecordingClipboard::new();
        copy_to_clipboard_for_app(&mut app, &recorder, r#"{"event":"scan"}"#, "Copied JSON.");
        assert_eq!(
            recorder.writes.borrow().as_slice(),
            &[r#"{"event":"scan"}"#.to_string()]
        );
        assert_eq!(app.status_message.as_deref(), Some("Copied JSON."));
    }

    #[test]
    fn make_paths_breakable_inserts_zero_width_space_after_separators() {
        let wrapped = make_paths_breakable(r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic");
        assert!(wrapped.contains("\\\u{200b}Users\\\u{200b}AMMAR-PC"));
        assert_eq!(
            wrapped.replace('\u{200b}', ""),
            r"C:\Users\AMMAR-PC\AppData\Roaming\WinMedic"
        );
    }
}
