//! Modal view-model projection in strict precedence order:
//! `Confirm` > `CrashReport` > `UsagePreview` > `UsageConsent` > `SettingInput` > `Help`.

use crate::app::{App, ConfirmRequest, TAB_SETTINGS};
use crate::gui::{ModalState, ShortcutRow};
use slint::{ModelRc, SharedString, VecModel};
use std::rc::Rc;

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
                state.confirm_body = body.join("\n").into();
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

/// Copy UTF-8 text to the Windows clipboard (used when opening a crash report
/// on GitHub). Inert outside Windows or in tests.
pub fn copy_to_clipboard(text: &str) {
    #[cfg(all(windows, not(test)))]
    {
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
                return;
            }
            let _ = EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if !hmem.is_null() {
                let dst = GlobalLock(hmem) as *mut u16;
                if !dst.is_null() {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                    let _ = GlobalUnlock(hmem);
                    let _ = SetClipboardData(CF_UNICODETEXT, hmem);
                }
            }
            let _ = CloseClipboard();
        }
    }
    #[cfg(any(not(windows), test))]
    {
        let _ = text;
    }
}
