//! Translating Slint key events into the toolkit-neutral [`crate::app::Key`].
//!
//! Keeps [`crate::app::input::handle_key`] completely free of Slint types.

use crate::app::Key;
use slint::platform::Key as SlintKey;

/// Translate a Slint key event into a WinMedic [`Key`].
///
/// While `text_input_focused` is true, only `F7` (and `Esc` when a modal owns
/// it) is forwarded so typing into the findings search box or setting numeric
/// input never triggers single-letter shortcuts like `s` or `q`.
pub fn translate(
    text: &str,
    ctrl: bool,
    shift: bool,
    repeat: bool,
    text_input_focused: bool,
    dialog_open: bool,
) -> Option<Key> {
    let key = parse_key(text, ctrl, shift)?;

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

fn parse_key(text: &str, ctrl: bool, shift: bool) -> Option<Key> {
    let mut chars = text.chars();
    let ch = chars.next()?;
    if chars.next().is_some() {
        return None;
    }

    // Check Slint special keys encoded as Unicode Private Use / control chars.
    if ch == char::from(SlintKey::Return) {
        return Some(Key::Enter);
    }
    if ch == char::from(SlintKey::Escape) {
        return Some(Key::Esc);
    }
    if ch == char::from(SlintKey::Backspace) {
        return Some(Key::Backspace);
    }
    if ch == char::from(SlintKey::UpArrow) {
        return Some(Key::Up);
    }
    if ch == char::from(SlintKey::DownArrow) {
        return Some(Key::Down);
    }
    if ch == char::from(SlintKey::LeftArrow) {
        return Some(Key::Left);
    }
    if ch == char::from(SlintKey::RightArrow) {
        return Some(Key::Right);
    }
    if ch == char::from(SlintKey::PageUp) {
        return Some(Key::PageUp);
    }
    if ch == char::from(SlintKey::PageDown) {
        return Some(Key::PageDown);
    }
    if ch == char::from(SlintKey::Home) {
        return Some(Key::Home);
    }
    if ch == char::from(SlintKey::End) {
        return Some(Key::End);
    }
    if ch == char::from(SlintKey::F7) {
        return Some(Key::F7);
    }
    if ch == char::from(SlintKey::Tab) || ch == char::from(SlintKey::Backtab) {
        if ctrl {
            return Some(if shift || ch == char::from(SlintKey::Backtab) {
                Key::BackTab
            } else {
                Key::Tab
            });
        }
        return None;
    }

    // Printable character shortcuts (ignore Ctrl+letter system combos).
    if !ctrl && !ch.is_control() {
        return Some(Key::Char(ch));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_blocks_shortcuts_except_f7_and_modal_esc() {
        assert_eq!(translate("s", false, false, false, true, false), None);
        assert_eq!(translate("q", false, false, false, true, false), None);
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
    fn non_navigation_keys_do_not_repeat() {
        assert_eq!(translate("s", false, false, true, false, false), None);
        let down = char::from(SlintKey::DownArrow).to_string();
        assert_eq!(
            translate(&down, false, false, true, false, false),
            Some(Key::Down)
        );
    }
}
