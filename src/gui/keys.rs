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

    fn key_text(k: SlintKey) -> String {
        char::from(k).to_string()
    }

    #[test]
    fn translates_shortcuts_navigation_tab_and_repeat_rules() {
        let plain = |s: &str, shift: bool| translate(s, false, shift, false, false, false);
        for (input, shift, expected) in [
            ("e", false, Key::Char('e')),
            ("E", true, Key::Char('E')),
            ("?", true, Key::Char('?')),
            ("/", false, Key::Char('/')),
            ("s", false, Key::Char('s')),
            ("l", false, Key::Char('l')),
            ("L", true, Key::Char('L')),
            (" ", false, Key::Char(' ')),
            ("+", true, Key::Char('+')),
            ("-", false, Key::Char('-')),
        ] {
            assert_eq!(plain(input, shift), Some(expected));
        }

        for (sk, expected) in [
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
        ] {
            assert_eq!(plain(&key_text(sk), false), Some(expected));
        }

        // Bare Tab/Backtab stay with Slint; Ctrl+Tab / Ctrl+Shift+Tab cycle views.
        let (tab, backtab) = (key_text(SlintKey::Tab), key_text(SlintKey::Backtab));
        assert_eq!(plain(&tab, false), None);
        assert_eq!(plain(&backtab, true), None);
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

        // Repeat suppression for non-navigation keys; repeat allowed for navigation/Backspace.
        let rep = |s: &str| translate(s, false, false, true, false, false);
        for s in [
            "s".into(),
            key_text(SlintKey::F7),
            key_text(SlintKey::Escape),
        ] {
            assert_eq!(rep(&s), None);
        }
        for (sk, expected) in [
            (SlintKey::UpArrow, Key::Up),
            (SlintKey::DownArrow, Key::Down),
            (SlintKey::PageUp, Key::PageUp),
            (SlintKey::PageDown, Key::PageDown),
            (SlintKey::Backspace, Key::Backspace),
        ] {
            assert_eq!(rep(&key_text(sk)), Some(expected));
        }
    }

    #[test]
    fn typing_mode_and_modifier_chords_enforce_guards() {
        let typing = |s: &str, modal: bool| translate(s, false, false, false, true, modal);
        for s in ["s", "q", "e", "f", "l", "?", "/", " "] {
            assert_eq!(typing(s, false), None);
        }
        assert_eq!(typing(&key_text(SlintKey::Return), false), None);
        assert_eq!(typing(&key_text(SlintKey::DownArrow), false), None);
        assert_eq!(typing(&key_text(SlintKey::F7), false), Some(Key::F7));
        assert_eq!(typing(&key_text(SlintKey::Escape), false), None);
        assert_eq!(typing(&key_text(SlintKey::Escape), true), Some(Key::Esc));

        // Unbound special keys, Ctrl+letter, Alt, and Meta chords are rejected; AltGr passes.
        for k in [
            SlintKey::F1,
            SlintKey::F4,
            SlintKey::Delete,
            SlintKey::Control,
        ] {
            assert_eq!(
                translate(&key_text(k), false, false, false, false, false),
                None
            );
        }
        assert_eq!(translate("c", true, false, false, false, false), None);
        let mods =
            |s: &str, c, a, m| translate_with_modifiers(s, c, a, m, false, false, false, false);
        assert_eq!(mods(&key_text(SlintKey::F4), false, true, false), None);
        assert_eq!(mods("s", false, false, true), None);
        assert_eq!(mods("[", true, true, false), Some(Key::Char('[')));
    }
}
