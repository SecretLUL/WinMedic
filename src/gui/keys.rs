//! Translating Slint key events into the toolkit-neutral [`crate::app::Key`].
//!
//! Keeps [`crate::app::input::handle_key`] completely free of Slint types.

use crate::app::Key;
use slint::platform::Key as SlintKey;

/// Translate a Slint key event into a WinMedic [`Key`].
///
/// While `text_input_focused` is true, only `F7` (and `Esc` when a modal owns
/// it) is forwarded so typing into the findings search box or setting numeric
/// input never triggers single-letter shortcuts like `s`, `e`, `f`, `l`, `/`,
/// `?`, or `q`.
pub fn translate(
    text: &str,
    ctrl: bool,
    shift: bool,
    repeat: bool,
    text_input_focused: bool,
    dialog_open: bool,
) -> Option<Key> {
    translate_with_modifiers(
        text,
        ctrl,
        false,
        false,
        shift,
        repeat,
        text_input_focused,
        dialog_open,
    )
}

/// Full modifier-aware variant of [`translate`] that also ignores `Alt` and
/// `Meta` (Windows-key) system chords such as `Alt+F4` or `Win+S`.
#[allow(clippy::too_many_arguments)]
pub fn translate_with_modifiers(
    text: &str,
    ctrl: bool,
    alt: bool,
    meta: bool,
    shift: bool,
    repeat: bool,
    text_input_focused: bool,
    dialog_open: bool,
) -> Option<Key> {
    if meta || (alt && !ctrl) {
        return None;
    }

    let key = parse_key(text, ctrl, alt, shift)?;

    // Ignore auto-repeat for non-navigation keys (mirrors #269).
    if repeat && !repeats_when_held(key) {
        return None;
    }

    if text_input_focused {
        if key == Key::F7 || (key == Key::Esc && dialog_open) {
            return Some(key);
        }
        return None;
    }

    Some(key)
}

fn repeats_when_held(key: Key) -> bool {
    matches!(
        key,
        Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Backspace
    )
}

/// Slint encodes non-ASCII special keys (function keys, modifiers, Delete,
/// Insert, media keys, etc.) in the Unicode Private Use Area (`U+E000..=U+F8FF`).
fn is_slint_private_use(ch: char) -> bool {
    ('\u{e000}'..='\u{f8ff}').contains(&ch)
}

fn parse_key(text: &str, ctrl: bool, alt: bool, shift: bool) -> Option<Key> {
    let mut chars = text.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }

    // Check Slint special keys encoded as Unicode Private Use / control chars.
    if ch == char::from(SlintKey::Return) || ch == '\r' {
        return (!ctrl && !alt).then_some(Key::Enter);
    }
    if ch == char::from(SlintKey::Escape) {
        return (!ctrl && !alt).then_some(Key::Esc);
    }
    if ch == char::from(SlintKey::Backspace) {
        return (!ctrl && !alt).then_some(Key::Backspace);
    }
    if ch == char::from(SlintKey::UpArrow) {
        return (!ctrl && !alt).then_some(Key::Up);
    }
    if ch == char::from(SlintKey::DownArrow) {
        return (!ctrl && !alt).then_some(Key::Down);
    }
    if ch == char::from(SlintKey::LeftArrow) {
        return (!ctrl && !alt).then_some(Key::Left);
    }
    if ch == char::from(SlintKey::RightArrow) {
        return (!ctrl && !alt).then_some(Key::Right);
    }
    if ch == char::from(SlintKey::PageUp) {
        return (!ctrl && !alt).then_some(Key::PageUp);
    }
    if ch == char::from(SlintKey::PageDown) {
        return (!ctrl && !alt).then_some(Key::PageDown);
    }
    if ch == char::from(SlintKey::Home) {
        return (!ctrl && !alt).then_some(Key::Home);
    }
    if ch == char::from(SlintKey::End) {
        return (!ctrl && !alt).then_some(Key::End);
    }
    if ch == char::from(SlintKey::F7) {
        return (!ctrl && !alt).then_some(Key::F7);
    }
    if ch == char::from(SlintKey::Tab) || ch == char::from(SlintKey::Backtab) {
        // Bare Tab / Shift+Tab stays with Slint for focus traversal; Ctrl+Tab
        // and Ctrl+Shift+Tab cycle WinMedic's top-level tabs.
        if ctrl && !alt {
            return Some(if shift || ch == char::from(SlintKey::Backtab) {
                Key::BackTab
            } else {
                Key::Tab
            });
        }
        return None;
    }

    // Space (encoded as ' ' by SlintKey::Space).
    if ch == char::from(SlintKey::Space) {
        return (!ctrl && !alt).then_some(Key::Char(' '));
    }

    // Never turn unbound Slint PUA special/modifier keys (F1-F6, F8-F12,
    // Delete, Shift, Control, Alt, Meta) into printable characters.
    if ch.is_control() || is_slint_private_use(ch) {
        return None;
    }

    // Printable character shortcuts. Allow AltGr (reported as ctrl && alt on
    // Windows for symbols like `[` / `]` on European layouts), while rejecting
    // plain Ctrl+letter chords (Ctrl+C, Ctrl+V, Ctrl+A).
    if !ctrl || alt {
        return Some(Key::Char(ch));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_shortcuts_and_navigation_keys() {
        // Single-letter and symbol shortcuts (including shifted variants).
        for (input, shift, expected) in [
            ("e", false, Key::Char('e')),
            ("E", true, Key::Char('E')),
            ("?", true, Key::Char('?')),
            ("/", false, Key::Char('/')),
            ("f", false, Key::Char('f')),
            ("F", true, Key::Char('F')),
            ("s", false, Key::Char('s')),
            ("S", true, Key::Char('S')),
            ("l", false, Key::Char('l')),
            ("L", true, Key::Char('L')),
            (" ", false, Key::Char(' ')),
            ("+", true, Key::Char('+')),
            ("-", false, Key::Char('-')),
        ] {
            assert_eq!(
                translate(input, false, shift, false, false, false),
                Some(expected),
                "input={input:?}"
            );
        }

        // Special Slint keys.
        let special = [
            (SlintKey::F7, Key::F7),
            (SlintKey::Escape, Key::Esc),
            (SlintKey::Return, Key::Enter),
            (SlintKey::Backspace, Key::Backspace),
            (SlintKey::Space, Key::Char(' ')),
            (SlintKey::UpArrow, Key::Up),
            (SlintKey::DownArrow, Key::Down),
            (SlintKey::LeftArrow, Key::Left),
            (SlintKey::RightArrow, Key::Right),
            (SlintKey::PageUp, Key::PageUp),
            (SlintKey::PageDown, Key::PageDown),
            (SlintKey::Home, Key::Home),
            (SlintKey::End, Key::End),
        ];
        for (slint_key, expected) in special {
            let text = char::from(slint_key).to_string();
            assert_eq!(
                translate(&text, false, false, false, false, false),
                Some(expected),
                "slint_key={slint_key:?}"
            );
        }

        // Tab: bare Tab stays with Slint; Ctrl+Tab / Ctrl+Shift+Tab cycle views.
        let tab = char::from(SlintKey::Tab).to_string();
        let backtab = char::from(SlintKey::Backtab).to_string();
        assert_eq!(translate(&tab, false, false, false, false, false), None);
        assert_eq!(translate(&backtab, false, true, false, false, false), None);
        assert_eq!(
            translate(&tab, true, false, false, false, false),
            Some(Key::Tab)
        );
        assert_eq!(
            translate(&tab, true, true, false, false, false),
            Some(Key::BackTab)
        );
        assert_eq!(
            translate(&backtab, true, false, false, false, false),
            Some(Key::BackTab)
        );
    }

    #[test]
    fn typing_blocks_shortcuts_except_f7_and_modal_esc() {
        for input in ["s", "q", "e", "f", "l", "?", "/", " "] {
            assert_eq!(
                translate(input, false, false, false, true, false),
                None,
                "shortcut {input:?} leaked while typing"
            );
        }
        let enter = char::from(SlintKey::Return).to_string();
        assert_eq!(translate(&enter, false, false, false, true, false), None);
        let down = char::from(SlintKey::DownArrow).to_string();
        assert_eq!(translate(&down, false, false, false, true, false), None);

        let f7 = char::from(SlintKey::F7).to_string();
        assert_eq!(
            translate(&f7, false, false, false, true, false),
            Some(Key::F7)
        );
        let esc = char::from(SlintKey::Escape).to_string();
        assert_eq!(translate(&esc, false, false, false, true, false), None);
        assert_eq!(
            translate(&esc, false, false, false, true, true),
            Some(Key::Esc)
        );
    }

    #[test]
    fn unbound_slint_special_keys_and_system_chords_are_rejected() {
        for ignored in [
            SlintKey::F1,
            SlintKey::F4,
            SlintKey::F12,
            SlintKey::Delete,
            SlintKey::Insert,
            SlintKey::Shift,
            SlintKey::Control,
            SlintKey::Alt,
            SlintKey::Meta,
        ] {
            let text = char::from(ignored).to_string();
            assert_eq!(
                translate(&text, false, false, false, false, false),
                None,
                "unbound Slint key {ignored:?} should be rejected"
            );
        }

        // Ctrl+letter clipboard/editing combos are never mapped to shortcuts.
        assert_eq!(translate("c", true, false, false, false, false), None);
        assert_eq!(translate("s", true, false, false, false, false), None);

        // Alt and Meta chords are rejected by translate_with_modifiers.
        let f4 = char::from(SlintKey::F4).to_string();
        assert_eq!(
            translate_with_modifiers(&f4, false, true, false, false, false, false, false),
            None
        );
        assert_eq!(
            translate_with_modifiers("s", false, false, true, false, false, false, false),
            None
        );
        // AltGr symbols (ctrl + alt on Windows) still translate.
        assert_eq!(
            translate_with_modifiers("[", true, true, false, false, false, false, false),
            Some(Key::Char('['))
        );
    }

    #[test]
    fn non_navigation_keys_do_not_repeat() {
        assert_eq!(translate("s", false, false, true, false, false), None);
        let f7 = char::from(SlintKey::F7).to_string();
        assert_eq!(translate(&f7, false, false, true, false, false), None);
        let esc = char::from(SlintKey::Escape).to_string();
        assert_eq!(translate(&esc, false, false, true, false, false), None);

        for repeating in [
            (SlintKey::UpArrow, Key::Up),
            (SlintKey::DownArrow, Key::Down),
            (SlintKey::PageUp, Key::PageUp),
            (SlintKey::PageDown, Key::PageDown),
            (SlintKey::Backspace, Key::Backspace),
        ] {
            let text = char::from(repeating.0).to_string();
            assert_eq!(
                translate(&text, false, false, true, false, false),
                Some(repeating.1)
            );
        }
    }
}
