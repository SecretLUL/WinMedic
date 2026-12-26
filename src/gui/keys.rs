//! Translates Slint key events into toolkit-neutral [`crate::app::Key`].

use crate::app::Key;
use slint::platform::Key as SlintKey;

const SPECIAL_KEYS: &[(SlintKey, Key)] = &[
    (SlintKey::Return, Key::Enter),
    (SlintKey::Escape, Key::Esc),
    (SlintKey::Backspace, Key::Backspace),
    (SlintKey::UpArrow, Key::Up),
    (SlintKey::DownArrow, Key::Down),
    (SlintKey::LeftArrow, Key::Left),
    (SlintKey::RightArrow, Key::Right),
    (SlintKey::PageUp, Key::PageUp),
    (SlintKey::PageDown, Key::PageDown),
    (SlintKey::Home, Key::Home),
    (SlintKey::End, Key::End),
    (SlintKey::F7, Key::F7),
    (SlintKey::Space, Key::Char(' ')),
];

/// Ignore system chords and suppress non-navigation auto-repeat; while typing,
/// forward only `F7` (and `Esc` when a modal owns it).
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
    if repeat
        && !matches!(
            key,
            Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Backspace
        )
    {
        return None;
    }
    if text_input_focused && !(key == Key::F7 || (key == Key::Esc && dialog_open)) {
        return None;
    }
    Some(key)
}

fn parse_key(text: &str, ctrl: bool, alt: bool, shift: bool) -> Option<Key> {
    let mut chars = text.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    if ch == '\r' {
        return (!ctrl && !alt).then_some(Key::Enter);
    }
    if let Some(&(_, key)) = SPECIAL_KEYS.iter().find(|&&(sk, _)| ch == char::from(sk)) {
        return (!ctrl && !alt).then_some(key);
    }
    if ch == char::from(SlintKey::Tab) || ch == char::from(SlintKey::Backtab) {
        // Bare Tab stays with Slint focus traversal; Ctrl+Tab cycles top-level tabs.
        return (ctrl && !alt).then_some(if shift || ch == char::from(SlintKey::Backtab) {
            Key::BackTab
        } else {
            Key::Tab
        });
    }
    // Reject control keys and Slint Private Use Area special/modifier keys.
    if ch.is_control() || ('\u{e000}'..='\u{f8ff}').contains(&ch) {
        return None;
    }
    // Allow AltGr (`ctrl && alt` on Windows) for layout symbols while blocking plain `Ctrl+letter`.
    (!ctrl || alt).then_some(Key::Char(ch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_text(k: SlintKey) -> String {
        char::from(k).to_string()
    }

    #[test]
    fn typing_mode_and_modifier_chords_enforce_guards() {
        let tr = |s: &str, c, a, m, sh, rep, typing, modal| {
            translate_with_modifiers(s, c, a, m, sh, rep, typing, modal)
        };
        for (input, shift, expected) in [
            ("e", false, Some(Key::Char('e'))),
            ("?", true, Some(Key::Char('?'))),
            ("l", false, Some(Key::Char('l'))),
            (&key_text(SlintKey::F7), false, Some(Key::F7)),
            (&key_text(SlintKey::Tab), false, None),
            (&key_text(SlintKey::Backtab), true, None),
            (&key_text(SlintKey::F1), false, None),
            (&key_text(SlintKey::Delete), false, None),
        ] {
            assert_eq!(
                tr(input, false, false, false, shift, false, false, false),
                expected
            );
        }
        assert_eq!(
            tr(
                &key_text(SlintKey::Tab),
                true,
                false,
                false,
                false,
                false,
                false,
                false
            ),
            Some(Key::Tab)
        );
        assert_eq!(
            tr(
                &key_text(SlintKey::Tab),
                true,
                false,
                false,
                true,
                false,
                false,
                false
            ),
            Some(Key::BackTab)
        );
        assert_eq!(
            tr("s", false, false, false, false, true, false, false),
            None
        );
        assert_eq!(
            tr(
                &key_text(SlintKey::DownArrow),
                false,
                false,
                false,
                false,
                true,
                false,
                false
            ),
            Some(Key::Down)
        );

        for s in [
            "s",
            "q",
            "l",
            "/",
            &key_text(SlintKey::Return),
            &key_text(SlintKey::Escape),
        ] {
            assert_eq!(tr(s, false, false, false, false, false, true, false), None);
        }
        assert_eq!(
            tr(
                &key_text(SlintKey::F7),
                false,
                false,
                false,
                false,
                false,
                true,
                false
            ),
            Some(Key::F7)
        );
        assert_eq!(
            tr(
                &key_text(SlintKey::Escape),
                false,
                false,
                false,
                false,
                false,
                true,
                true
            ),
            Some(Key::Esc)
        );
        assert_eq!(
            tr("c", true, false, false, false, false, false, false),
            None
        );
        assert_eq!(
            tr(
                &key_text(SlintKey::F4),
                false,
                true,
                false,
                false,
                false,
                false,
                false
            ),
            None
        );
        assert_eq!(
            tr("s", false, false, true, false, false, false, false),
            None
        );
        assert_eq!(
            tr("[", true, true, false, false, false, false, false),
            Some(Key::Char('['))
        );
    }
}
