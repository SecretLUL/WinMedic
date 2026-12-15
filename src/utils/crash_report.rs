//! WinMedic's own crashes, which the window offers to send, and the report
//! it sends (#236).
//!
//! A panic leaves a crash log (`utils::crash_log`). A crash no hook sees, such
//! as the abort that ended 0.10.0 during the WinSxS step, leaves only what
//! Windows logs for it: Application Error 1000 in the Application log. At its
//! next start the window offers the newest of them, once. Nothing leaves the
//! PC without a click, and what leaves is shown first, with the user and the
//! computer it names replaced: the report becomes a public GitHub issue.

use crate::utils::event_xml::{EventRecord, event_query};
use chrono::{DateTime, Utc};

/// Where a report goes: the bug report form of WinMedic's repository.
pub const ISSUE_URL_PREFIX: &str = "https://github.com/SecretLUL/WinMedic/issues/new?";

/// Windows may hand on no more than 2083 characters of a URL
/// (INTERNET_MAX_URL_LENGTH), and a longer one can arrive cut. What does not
/// fit goes to the clipboard instead.
pub const MAX_URL_LEN: usize = 2000;

/// How far back Windows' record of a crash is read.
const LOOKBACK_DAYS: u64 = 30;

/// WinMedic's crashes as Windows logged them, among every program's, newest
/// first. `wevtutil` cannot filter on the start of a name, and the release is
/// downloaded as `winmedic-v0.12.0.exe`: [`from_event`] picks them out.
pub fn own_crashes_query() -> Vec<String> {
    event_query(
        "Application",
        &format!(
            "Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= {}]",
            LOOKBACK_DAYS * 86_400_000
        ),
        300,
    )
}

/// A crash of WinMedic, as a report tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub when: DateTime<Utc>,
    /// One line: the panic's message, or the exception and where it struck.
    pub summary: String,
    pub version: String,
    /// The Windows build the crash log names; a crash Windows logged names
    /// none.
    pub windows: Option<String>,
    /// How WinMedic was started, as the crash log names it.
    pub mode: Option<String>,
    /// The crash log as it was written or, for a crash Windows logged, in the
    /// same layout, so that `scripts/resolve-crash-log.ps1` reads both.
    pub log: String,
}

impl Crash {
    /// A crash log as `crash_log::Report::render` wrote it.
    pub fn from_crash_log(text: &str) -> Option<Self> {
        let version = text
            .lines()
            .next()?
            .strip_prefix("WinMedic ")?
            .strip_suffix(" panicked")?
            .to_string();
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::to_string)
        };
        let when = DateTime::parse_from_str(&field("Time: ")?, "%Y-%m-%d %H:%M:%S %:z")
            .ok()?
            .with_timezone(&Utc);
        let summary = text
            .lines()
            .skip_while(|line| *line != "Message:")
            .nth(1)
            .map(|line| line.trim().to_string())
            .unwrap_or_default();
        Some(Self {
            when,
            summary,
            version,
            windows: field("Windows: "),
            mode: field("Mode: "),
            log: text.to_string(),
        })
    }

    /// A crash Windows logged as Application Error 1000, if the program was
    /// WinMedic.
    pub fn from_event(event: &EventRecord) -> Option<Self> {
        let crash = event.app_crash()?;
        let app = crash.app;
        let name = app.to_ascii_lowercase();
        if !(name.starts_with("winmedic") && name.ends_with(".exe")) {
            return None;
        }
        let when = DateTime::parse_from_rfc3339(event.time_created.as_deref()?)
            .ok()?
            .with_timezone(&Utc);
        let version = crash.app_version.to_string();
        let exception = crash.exception;
        let module = crash.module;
        let frame = match u64::from_str_radix(crash.offset, 16).ok() {
            Some(offset) => format!("{module}+{offset:#x}"),
            None => module.to_string(),
        };
        let log = format!(
            "WinMedic {version} stopped\n\
             Time: {}\n\
             Program: {app}\n\
             Exception: {exception}\n\
             \n\
             Stack (return addresses; scripts/resolve-crash-log.ps1 and the release's PDB resolve them):\n\
             \x20 {frame}\n",
            when.format("%Y-%m-%d %H:%M:%S UTC"),
        );
        Some(Self {
            when,
            summary: format!("Exception {exception} in {frame}"),
            version,
            windows: None,
            mode: None,
            log,
        })
    }
}

/// The crashes after `seen_until`, newest first: crash logs, and what Windows
/// logged.
pub fn crashes_since(
    crash_logs: &[String],
    events: &[EventRecord],
    seen_until: DateTime<Utc>,
) -> Vec<Crash> {
    let mut crashes: Vec<Crash> = crash_logs
        .iter()
        .filter_map(|text| Crash::from_crash_log(text))
        .chain(events.iter().filter_map(Crash::from_event))
        .filter(|crash| crash.when > seen_until)
        .collect();
    crashes.sort_by_key(|crash| std::cmp::Reverse(crash.when));
    crashes
}

/// What names this PC and its user in a report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// `C:\Users\<name>`.
    pub profile: String,
    pub user: String,
    pub computer: String,
    pub domain: String,
}

impl Identity {
    /// The signed-in user's, from the environment.
    pub fn of_this_pc() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        Self {
            profile: var("USERPROFILE"),
            user: var("USERNAME"),
            computer: var("COMPUTERNAME"),
            domain: var("USERDOMAIN"),
        }
    }

    /// `text` with the profile folder, the user name and the computer name
    /// replaced. A name counts only as a whole word, so that a user called
    /// "Win" leaves "Windows" alone, and the profile path matches only on a
    /// path boundary so `C:\Users\john` never corrupts `C:\Users\JohnSmith`
    /// or `C:\Users\john.surname`.
    pub fn scrub(&self, text: &str) -> String {
        let mut text = replace_path_prefix_ignoring_case(text, &self.profile, "%USERPROFILE%");
        text = replace_ignoring_case(&text, &self.computer, "<computer>", true);
        replace_ignoring_case(&text, &self.user, "<user>", true)
    }

    /// Strict privacy redaction for sharing scan summaries and public crash
    /// reports: replaces the profile path (including forward-slash and escaped
    /// double-backslash `{:?}` variants) on path boundaries, then redacts any
    /// other `<Drive>:\Users\<account>` paths, then scrubs computer name, AD
    /// `USERDOMAIN`, username, Windows domain/machine SIDs (`S-1-5-21-...`),
    /// and embedded URL credentials/query tokens.
    pub fn scrub_for_sharing(&self, text: &str) -> String {
        let mut out = replace_path_prefix_ignoring_case(text, &self.profile, "%USERPROFILE%");
        if self.profile.contains('\\') {
            let forward = self.profile.replace('\\', "/");
            out = replace_path_prefix_ignoring_case(&out, &forward, "%USERPROFILE%");
            let escaped = self.profile.replace('\\', r"\\");
            out = replace_path_prefix_ignoring_case(&out, &escaped, "%USERPROFILE%");
        }
        // Scrub generic `<Drive>:\Users\<account>` paths BEFORE replacing the
        // bare username token so another account whose name starts with our
        // username (e.g. `C:\Users\john.surname\...` when user is `john`) is
        // redacted as a single `<user>` segment rather than `<user>.surname`.
        out = scrub_generic_user_paths(&out);
        out = replace_ignoring_case(&out, &self.computer, "<computer>", true);
        let domain = self.domain.trim();
        if domain.len() >= 2
            && !domain.eq_ignore_ascii_case(&self.computer)
            && !domain.eq_ignore_ascii_case("WORKGROUP")
            && !domain.eq_ignore_ascii_case("NT AUTHORITY")
            && !domain.eq_ignore_ascii_case("BUILTIN")
        {
            out = replace_ignoring_case(&out, domain, "<domain>", true);
        }
        out = replace_ignoring_case(&out, &self.user, "<user>", true);
        out = scrub_sids(&out);
        scrub_url_secrets(&out)
    }
}

/// Built-in Windows profile folder names under `<Drive>:\Users\` that do not
/// identify a person and are safe to keep readable.
const BUILTIN_USER_FOLDERS: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "<user>",
    "%userprofile%",
];

/// Match `<Drive>:\Users\`, `<Drive>:/Users/`, or Rust `{:?}`-escaped
/// `<Drive>:\\Users\\` starting at byte offset `i`, returning the byte offset
/// right after the trailing separator.
fn match_users_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len()
        || !bytes[i].is_ascii_alphabetic()
        || bytes[i + 1] != b':'
        || (i > 0 && bytes[i - 1].is_ascii_alphanumeric())
    {
        return None;
    }
    let (sep_len, sep_is_escaped) = if i + 3 < bytes.len() && &bytes[i + 2..i + 4] == b"\\\\" {
        (2, true)
    } else if matches!(bytes[i + 2], b'\\' | b'/') {
        (1, false)
    } else {
        return None;
    };
    let users_start = i + 2 + sep_len;
    let users_end = users_start + 5;
    if users_end + sep_len > bytes.len()
        || !bytes[users_start..users_end].eq_ignore_ascii_case(b"users")
    {
        return None;
    }
    if sep_is_escaped {
        (&bytes[users_end..users_end + 2] == b"\\\\").then_some(users_end + 2)
    } else {
        matches!(bytes[users_end], b'\\' | b'/').then_some(users_end + 1)
    }
}

/// Prose words that commonly follow a profile path in sentences without
/// being part of a multi-word Windows username folder.
const PROSE_STOPS: &[&str] = &[
    "on", "in", "at", "to", "for", "from", "with", "by", "of", "and", "or", "is", "was", "are",
    "has", "have", "when", "while", "after", "before", "still", "because", "that", "which",
    "cannot", "could", "did", "does", "failed", "not", "uses", "using", "found", "detected",
];

/// Extract the user folder segment from `raw_seg` when no path separator
/// immediately follows it (e.g. `ProfileImagePath=C:\Users\John Doe)` or
/// `... still in C:\Users\John Doe.`), while avoiding swallowing prose words
/// like `on`, `in`, `at`, `when` that follow a single-word folder name.
fn trailing_user_segment(raw_seg: &str) -> &str {
    let trimmed = raw_seg.trim_end_matches(['.', ':', '!', ' ']);
    if !trimmed.contains(char::is_whitespace) {
        return trimmed;
    }
    let mut end = 0usize;
    let mut words = 0usize;
    let mut idx = 0usize;
    let bytes = trimmed.as_bytes();
    while idx < bytes.len() && words < 3 {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let word = &trimmed[start..idx];
        let clean_word = word.trim_end_matches(['.', ':', '!']);
        if words > 0
            && PROSE_STOPS
                .iter()
                .any(|stop| clean_word.eq_ignore_ascii_case(stop))
        {
            break;
        }
        end = idx;
        words += 1;
    }
    trimmed[..end].trim_end_matches(['.', ':', '!', ' '])
}

/// Replace remaining `<Drive>:\Users\<account>`, `<Drive>:/Users/<account>`,
/// and escaped `<Drive>:\\Users\\<account>` path segments with `<user>`
/// (preserving `.bak` / `.000` temp-profile suffixes so profile-corruption
/// diagnostics stay actionable).
pub fn scrub_generic_user_paths(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        if let Some(prefix_end) = match_users_prefix(bytes, i) {
            // Read the account folder segment until separator or path delimiter.
            let rest = &text[prefix_end..];
            // Preserve already-redacted `<user>` placeholders so repeated
            // calls stay idempotent even though `>` is a delimiter below.
            if rest
                .as_bytes()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"<user>"))
            {
                out.push_str(&text[i..prefix_end + 6]);
                i = prefix_end + 6;
                continue;
            }
            let seg_len = rest
                .char_indices()
                .find(|&(_, ch)| {
                    matches!(
                        ch,
                        '\\' | '/'
                            | '"'
                            | '\''
                            | '`'
                            | '\n'
                            | '\r'
                            | '\t'
                            | ','
                            | ';'
                            | ')'
                            | ']'
                            | '}'
                            | '>'
                    )
                })
                .map_or(rest.len(), |(idx, _)| idx);

            let raw_seg = &rest[..seg_len];
            let next_is_sep = rest
                .as_bytes()
                .get(seg_len)
                .is_some_and(|b| matches!(b, b'\\' | b'/'));
            let seg = if next_is_sep {
                raw_seg
            } else {
                trailing_user_segment(raw_seg)
            };

            if !seg.is_empty() {
                let seg_lower = seg.to_ascii_lowercase();
                let is_builtin = BUILTIN_USER_FOLDERS.iter().any(|&b| seg_lower == b);
                if !is_builtin {
                    out.push_str(&text[i..prefix_end]);
                    // Preserve `.bak` suffix for temp-profile diagnostics.
                    if let Some(dot_idx) = seg.rfind('.')
                        && seg[dot_idx..].eq_ignore_ascii_case(".bak")
                    {
                        out.push_str("<user>");
                        out.push_str(&seg[dot_idx..]);
                    } else {
                        out.push_str("<user>");
                    }
                    i = prefix_end + seg.len();
                    continue;
                }
            }
        }

        // Advance one UTF-8 char.
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Replace Windows machine/domain SIDs (`S-1-5-21-<d>-<d>-<d>[-<rid>]`) with
/// `<SID>`, preserving any trailing `.bak` suffix.
pub fn scrub_sids(text: &str) -> String {
    const PREFIX: &[u8] = b"S-1-5-21-";
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + PREFIX.len() < bytes.len()
            && bytes[i..i + PREFIX.len()].eq_ignore_ascii_case(PREFIX)
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + PREFIX.len();
            let mut groups = 0usize;
            while j < bytes.len() {
                let start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j == start {
                    break;
                }
                groups += 1;
                if j < bytes.len() && bytes[j] == b'-' {
                    j += 1;
                } else {
                    break;
                }
            }
            if groups >= 3 {
                if j > i && bytes[j - 1] == b'-' {
                    j -= 1;
                }
                out.push_str("<SID>");
                i = j;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strip embedded URL userinfo (`://user:pass@` -> `://<redacted>@`) and query
/// strings (`?token=...` -> `?<redacted>`) on `http://`, `https://`, and
/// `ftp://` URLs.
pub fn scrub_url_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        let scheme_len = if bytes
            .get(i..i + 8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
        {
            Some(8)
        } else if bytes
            .get(i..i + 7)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"http://"))
        {
            Some(7)
        } else if bytes
            .get(i..i + 6)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"ftp://"))
        {
            Some(6)
        } else {
            None
        };

        if let Some(slen) = scheme_len {
            let rest = &text[i + slen..];
            let url_len = rest
                .char_indices()
                .find(|&(_, ch)| {
                    ch.is_whitespace()
                        || matches!(ch, '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',')
                })
                .map_or(rest.len(), |(idx, _)| idx);
            let url_body = &rest[..url_len];

            out.push_str(&text[i..i + slen]);
            let auth_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
            let authority = &url_body[..auth_end];
            if let Some((_, host_port)) = authority.rsplit_once('@') {
                out.push_str("<redacted>@");
                out.push_str(host_port);
            } else {
                out.push_str(authority);
            }

            let tail = &url_body[auth_end..];
            if let Some(q_idx) = tail.find('?') {
                out.push_str(&tail[..q_idx]);
                out.push_str("?<redacted>");
                if let Some(hash_rel) = tail[q_idx..].find('#') {
                    out.push_str(&tail[q_idx + hash_rel..]);
                }
            } else {
                out.push_str(tail);
            }

            i += slen + url_len;
            continue;
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Whether `after` begins at a path boundary after matching a profile path
/// such as `C:\Users\john` (so `C:\Users\john\AppData` matches while
/// `C:\Users\JohnSmith\AppData`, `C:\Users\john.surname\file`,
/// `C:\Users\john-admin\file`, and `C:\Users\John Doe\Desktop` do not).
fn is_path_prefix_end_boundary(needle: &str, after: &str) -> bool {
    if needle.ends_with(['\\', '/']) {
        return true;
    }
    let Some(next) = after.chars().next() else {
        return true;
    };
    if matches!(
        next,
        '\\' | '/'
            | '"'
            | '\''
            | '`'
            | '\n'
            | '\r'
            | '\t'
            | ','
            | ';'
            | ':'
            | ')'
            | ']'
            | '}'
            | '>'
    ) {
        return true;
    }
    if next == '.' {
        // Sentence-ending period (`... in C:\Users\john.`) is a boundary,
        // whereas `C:\Users\john.surname` or `C:\Users\john.bak` continues the
        // folder name.
        return after[1..].chars().next().is_none_or(|c| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}' | '>')
        });
    }
    if next == ' ' {
        // Distinguish prose (`C:\Users\john on DEV-BOX`) from a multi-word
        // folder name (`C:\Users\John Doe\Desktop` or `C:\Users\John Doe)`).
        let after_space = after.trim_start_matches(' ');
        if after_space.is_empty() {
            return true;
        }
        let next_token = after_space
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        if next_token.contains(['\\', '/']) {
            return false;
        }
        let clean = next_token
            .trim_end_matches(['.', ':', '!', '?', ',', ';', ')', ']', '}', '>', '"', '\'']);
        if !clean.is_empty()
            && !PROSE_STOPS
                .iter()
                .any(|stop| clean.eq_ignore_ascii_case(stop))
            && (after_space.len() == next_token.len()
                || next_token.ends_with(['.', ':', '!', ')', ']', '}', '>', '"', '\'']))
        {
            return false;
        }
        return true;
    }
    false
}

/// Replace every case-insensitive occurrence of profile path `needle` with
/// `with`, requiring a start word boundary and a path boundary at the end.
fn replace_path_prefix_ignoring_case(text: &str, needle: &str, with: &str) -> String {
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle_lower.is_empty() {
        return text.to_string();
    }
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut at = 0;
    while at < chars.len() {
        if let Some(length) = matches_at(&chars[at..], &needle_lower) {
            let start = chars[at].0;
            let end = chars
                .get(at + length)
                .map_or(text.len(), |(offset, _)| *offset);
            let start_ok = !word(text[..start].chars().last());
            let end_ok = is_path_prefix_end_boundary(needle, &text[end..]);
            if start_ok && end_ok {
                out.push_str(&text[copied..start]);
                out.push_str(with);
                copied = end;
                at += length;
                continue;
            }
        }
        at += 1;
    }
    out.push_str(&text[copied..]);
    out
}

/// `text` with every `needle` replaced by `with`, whatever its letters' case.
///
/// The search walks the text itself and lowercases one character at a time.
/// It used to look in a lowercased copy and, when that copy's length
/// differed, give up on case: `İ` (U+0130) grows from two bytes to three, so
/// one such letter anywhere in a crash log, as in Turkish tool output or an
/// account called İbrahim, left the profile path, the user name and the
/// computer name in the report (#270).
pub(crate) fn replace_ignoring_case(
    text: &str,
    needle: &str,
    with: &str,
    whole_word: bool,
) -> String {
    let needle: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle.is_empty() {
        return text.to_string();
    }
    let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut at = 0;
    while at < chars.len() {
        if let Some(length) = matches_at(&chars[at..], &needle) {
            let start = chars[at].0;
            let end = chars
                .get(at + length)
                .map_or(text.len(), |(offset, _)| *offset);
            let alone = !whole_word
                || (!word(text[..start].chars().last()) && !word(text[end..].chars().next()));
            if alone {
                out.push_str(&text[copied..start]);
                out.push_str(with);
                copied = end;
                at += length;
                continue;
            }
        }
        at += 1;
    }
    out.push_str(&text[copied..]);
    out
}

/// How many characters at the start of `chars` spell `needle`, which is in
/// lower case, when lowercased; `None` when they do not.
fn matches_at(chars: &[(usize, char)], needle: &[char]) -> Option<usize> {
    let mut matched = 0;
    for (count, (_, c)) in chars.iter().enumerate() {
        for lower in c.to_lowercase() {
            if needle.get(matched) != Some(&lower) {
                return None;
            }
            matched += 1;
        }
        if matched == needle.len() {
            return Some(count + 1);
        }
    }
    None
}

/// The bug report form, filled in for `crash`, and what the user has to paste
/// into it because it did not fit into the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueDraft {
    pub url: String,
    /// The crash log, for the clipboard, when the URL could not carry it.
    pub to_paste: Option<String>,
}

/// What a report says, already scrubbed: the title, and the text of each field
/// of `bug_report.yml` it fills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub title: String,
    pub fields: Vec<(&'static str, String)>,
    /// The crash log, for the form's "Anything else".
    pub log: String,
}

impl Report {
    pub fn of(crash: &Crash, identity: &Identity, windows_now: &str) -> Self {
        let summary = identity.scrub_for_sharing(&crash.summary);
        let mode = match crash.mode.as_deref() {
            Some("window") => "Desktop window (GUI)",
            Some("--auto-fix") => "Headless with repairs (--auto-fix)",
            Some("--dry-run") => "Simulation (--dry-run, or the simulation switch in the window)",
            Some("--scan") | Some("helper") => "Headless (--scan)",
            _ => "",
        };
        let bounded_summary = truncate(&summary, 240);
        let bounded_version = truncate(&crash.version, 64);
        let bounded_windows = truncate(
            &identity.scrub_for_sharing(crash.windows.as_deref().unwrap_or(windows_now)),
            128,
        );
        let mut fields = vec![
            (
                "what-happened",
                format!("WinMedic ran into an error of its own: {bounded_summary}"),
            ),
            (
                "reproduce",
                "Not known. WinMedic wrote the crash log below.".to_string(),
            ),
            ("version", format!("WinMedic {bounded_version}")),
            ("windows-build", bounded_windows),
        ];
        if !mode.is_empty() {
            fields.push(("mode", mode.to_string()));
        }
        Self {
            title: format!("Crash: {}", truncate(&summary, 80)),
            fields,
            log: identity.scrub_for_sharing(&crash.log),
        }
    }

    /// The text the window shows before anything is sent: everything the
    /// issue will say.
    pub fn preview(&self) -> String {
        let mut text = format!("Title: {}\n\n", self.title);
        for (field, value) in &self.fields {
            text.push_str(&format!("{}: {value}\n", label(field)));
        }
        text.push_str("\nAnything else:\n");
        text.push_str(&self.log);
        text
    }

    /// The form's URL, with the crash log in "Anything else" when it fits,
    /// and otherwise left for the clipboard.
    pub fn draft(&self) -> IssueDraft {
        const CLIPBOARD_NOTE: &str = "The crash log is on the clipboard: paste it here.";
        let fenced = format!("```text\n{}```", self.log);
        let with_log = self.url(&fenced);
        if with_log.len() <= MAX_URL_LEN {
            return IssueDraft {
                url: with_log,
                to_paste: None,
            };
        }
        let mut fallback = self.url(CLIPBOARD_NOTE);
        if fallback.len() > MAX_URL_LEN {
            // Heavy percent-encoding (e.g. non-ASCII or punctuation in summary)
            // can still push the URL over MAX_URL_LEN; trim variable fields so
            // the fallback URL always passes `validate_issue_url`.
            let mut trimmed = self.clone();
            for max_chars in [120, 60, 30, 10] {
                for (name, value) in &mut trimmed.fields {
                    if *name == "what-happened" || *name == "windows-build" || *name == "version" {
                        *value = truncate(value, max_chars);
                    }
                }
                trimmed.title = truncate(&trimmed.title, max_chars.min(60));
                fallback = trimmed.url(CLIPBOARD_NOTE);
                if fallback.len() <= MAX_URL_LEN {
                    break;
                }
            }
        }
        IssueDraft {
            url: fallback,
            to_paste: Some(fenced),
        }
    }

    /// No `labels=`: GitHub takes it only from someone allowed to label
    /// issues, and the form adds `bug` itself.
    fn url(&self, extra: &str) -> String {
        let mut url = format!(
            "{ISSUE_URL_PREFIX}template=bug_report.yml&title={}",
            encode(&self.title)
        );
        for (field, value) in &self.fields {
            url.push('&');
            url.push_str(field);
            url.push('=');
            url.push_str(&encode(value));
        }
        url.push_str("&extra=");
        url.push_str(&encode(extra));
        url
    }
}

/// The label `bug_report.yml` gives a field.
fn label(field: &str) -> &str {
    match field {
        "what-happened" => "What happened",
        "reproduce" => "Steps to reproduce",
        "version" => "WinMedic version",
        "windows-build" => "Windows version and build",
        "mode" => "How was it running?",
        other => other,
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text.chars().take(max_chars - 1).collect();
    format!("{cut}…")
}

/// Percent-encoding for a query value: everything but the unreserved
/// characters of RFC 3986.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Whether [`launch_issue_form`] would open `url`: WinMedic's bug report form
/// and nothing else, with a query of encoded values only.
///
/// `validate_release_url` cannot serve here: it refuses `&` and `%`, which
/// every filled-in form needs.
pub fn validate_issue_url(url: &str) -> Result<(), String> {
    let Some(query) = url.strip_prefix(ISSUE_URL_PREFIX) else {
        return Err(format!(
            "URL rejected (only {ISSUE_URL_PREFIX}... is allowed): {url}"
        ));
    };
    if url.len() > MAX_URL_LEN {
        return Err(format!(
            "URL rejected: {} characters, more than {MAX_URL_LEN}",
            url.len()
        ));
    }
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-_.~%&=".contains(c);
    if !query.chars().all(allowed) {
        return Err(format!("URL rejected: unexpected characters in {url}"));
    }
    Ok(())
}

/// Open the bug report form in the default browser.
///
/// The URL is checked by [`validate_issue_url`] first and then handed to
/// `explorer.exe`, as `updater::launch_browser` does: no command interpreter
/// reads it, so the `&` between its fields separates nothing but fields.
///
/// Tests check [`validate_issue_url`] instead: this opens a real browser.
pub fn launch_issue_form(url: &str) -> Result<(), String> {
    validate_issue_url(url)?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        Command::new(crate::utils::cmd::system_program("explorer.exe")?)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Could not open the default browser: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::crash_log::Report as Written;
    use crate::utils::decode::decode_output;
    use crate::utils::event_xml::parse_events;
    use chrono::{FixedOffset, TimeZone};

    /// The capture of WinMedic's own crash query in Windows Sandbox, right
    /// after a winmedic.exe that only aborts; see tests/fixtures/README.md.
    const OWN_CRASH: &[u8] =
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");
    /// Other programs' crashes, which the query also returns.
    const OTHERS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");

    fn written() -> String {
        Written {
            time: FixedOffset::east_opt(2 * 3600)
                .unwrap()
                .with_ymd_and_hms(2026, 10, 13, 0, 11, 49)
                .unwrap(),
            version: "0.11.0".to_string(),
            windows: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
            mode: "window".to_string(),
            thread: "tokio-rt-worker".to_string(),
            running: Some(
                r#"repair 'temp_files' of storage, at "Deleting C:\Users\AMMAR-PC\AppData\Local\Temp\x""#
                    .to_string(),
            ),
            location: r"src\modules\storage.rs:120:9".to_string(),
            message: "the count the repair read".to_string(),
            stack: vec!["winmedic-v0.11.0.exe+0x38772".to_string()],
        }
        .render()
    }

    fn identity() -> Identity {
        Identity {
            profile: r"C:\Users\AMMAR-PC".to_string(),
            user: "AMMAR-PC".to_string(),
            computer: "DESKTOP-416752K".to_string(),
            domain: String::new(),
        }
    }

    #[test]
    fn the_query_is_the_one_the_fixture_was_captured_with() {
        assert_eq!(
            own_crashes_query(),
            [
                "qe",
                "Application",
                "/q:*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= 2592000000]]]",
                "/f:xml",
                "/c:300",
                "/rd:true",
            ]
        );
    }

    #[test]
    fn a_crash_windows_logged_reads_like_a_crash_log() {
        let events = parse_events(&decode_output(OWN_CRASH));
        let crash = Crash::from_event(&events[0]).unwrap();
        assert_eq!(
            crash.when,
            Utc.with_ymd_and_hms(2026, 10, 12, 22, 24, 26).unwrap()
                + chrono::Duration::nanoseconds(464_814_900)
        );
        assert_eq!(crash.summary, "Exception c0000409 in winmedic.exe+0x1035");
        assert_eq!(crash.version, "0.0.0.0");
        assert!(
            crash.log.contains("\n  winmedic.exe+0x1035\n"),
            "{}",
            crash.log
        );
    }

    /// #260. The same event as Windows 10 logs it, without field names.
    /// Constructed; see tests/fixtures/README.md.
    #[test]
    fn a_crash_logged_without_field_names_is_read_too() {
        let events = parse_events(include_str!(
            "../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml"
        ));
        let own: Vec<Crash> = events.iter().filter_map(Crash::from_event).collect();
        assert_eq!(own.len(), 1, "Explorer's two crashes are not WinMedic's");
        assert_eq!(
            own[0].summary,
            "Exception c0000409 in winmedic-v0.12.0.exe+0x9a3b1c"
        );
        assert_eq!(own[0].version, "0.12.0.0");
        assert_eq!(
            own[0].when,
            Utc.with_ymd_and_hms(2026, 9, 24, 7, 2, 45).unwrap()
                + chrono::Duration::nanoseconds(990_011_200)
        );
    }

    #[test]
    fn other_programs_crashes_are_not_winmedics() {
        let events = parse_events(&decode_output(OTHERS));
        assert!(!events.is_empty());
        assert!(
            events
                .iter()
                .all(|event| Crash::from_event(event).is_none())
        );
    }

    #[test]
    fn a_crash_log_names_its_time_version_and_message() {
        let crash = Crash::from_crash_log(&written()).unwrap();
        assert_eq!(
            crash.when,
            Utc.with_ymd_and_hms(2026, 10, 12, 22, 11, 49).unwrap()
        );
        assert_eq!(crash.version, "0.11.0");
        assert_eq!(crash.summary, "the count the repair read");
        assert_eq!(crash.mode.as_deref(), Some("window"));
        assert!(Crash::from_crash_log("not a crash log").is_none());
    }

    #[test]
    fn only_crashes_after_the_last_offer_come_newest_first() {
        let mut events = parse_events(&decode_output(OWN_CRASH));
        events.extend(parse_events(&decode_output(OTHERS)));
        let logs = [written()];

        let all = crashes_since(&logs, &events, DateTime::<Utc>::MIN_UTC);
        let summaries: Vec<&str> = all.iter().map(|c| c.summary.as_str()).collect();
        assert_eq!(
            summaries,
            [
                "Exception c0000409 in winmedic.exe+0x1035",
                "the count the repair read"
            ]
        );

        let after_the_log = Utc.with_ymd_and_hms(2026, 10, 12, 22, 20, 0).unwrap();
        assert_eq!(crashes_since(&logs, &events, after_the_log).len(), 1);
        let after_both = Utc.with_ymd_and_hms(2026, 10, 12, 23, 0, 0).unwrap();
        assert!(crashes_since(&logs, &events, after_both).is_empty());
    }

    #[test]
    fn the_user_and_the_pc_are_replaced_and_windows_is_not() {
        let scrubbed = identity().scrub(
            r"C:\Users\AMMAR-PC\AppData\Local\Temp\x, c:\users\ammar-pc\Downloads, AMMAR-PC on DESKTOP-416752K, Windows",
        );
        assert_eq!(
            scrubbed,
            r"%USERPROFILE%\AppData\Local\Temp\x, %USERPROFILE%\Downloads, <user> on <computer>, Windows"
        );

        let short = Identity {
            user: "Win".to_string(),
            ..Identity::default()
        };
        assert_eq!(short.scrub("Win runs Windows"), "<user> runs Windows");
    }

    /// #270. Letters whose lower case has another length in UTF-8: `İ` grows,
    /// the Kelvin sign shrinks. Neither switches the replacing off, and
    /// neither moves it.
    #[test]
    fn a_letter_that_changes_length_in_lower_case_hides_no_name() {
        let turkish = "\u{130}\u{15f}lem ba\u{15f}ar\u{131}yla tamamland\u{131}.";
        let scrubbed = identity().scrub(&format!(
            r"{turkish} C:\Users\AMMAR-PC\x on DESKTOP-416752K, 300 {} for AMMAR-PC",
            '\u{212a}'
        ));
        assert_eq!(
            scrubbed,
            format!(
                r"{turkish} %USERPROFILE%\x on <computer>, 300 {} for <user>",
                '\u{212a}'
            )
        );

        // The name itself holds such a letter, in either case.
        let ibrahim = Identity {
            profile: "C:\\Users\\\u{130}brahim".to_string(),
            user: "\u{130}brahim".to_string(),
            computer: "PC-1".to_string(),
            domain: String::new(),
        };
        assert_eq!(
            ibrahim.scrub("C:\\USERS\\\u{130}BRAHIM\\Downloads, \u{130}brahim on pc-1"),
            r"%USERPROFILE%\Downloads, <user> on <computer>"
        );
    }

    #[test]
    fn a_report_fills_the_bug_report_form() {
        let crash = Crash::from_crash_log(&written()).unwrap();
        let report = Report::of(&crash, &identity(), "unused");

        assert_eq!(report.title, "Crash: the count the repair read");
        assert!(report.log.contains(r"%USERPROFILE%\AppData\Local\Temp\x"));
        assert!(!report.preview().contains("AMMAR-PC"));
        let field = |id: &str| {
            report
                .fields
                .iter()
                .find(|(name, _)| *name == id)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field("version"), Some("WinMedic 0.11.0"));
        assert_eq!(
            field("windows-build"),
            Some("Windows 11 Pro 25H2, build 26200.9550")
        );
        assert_eq!(field("mode"), Some("Desktop window (GUI)"));

        let draft = report.draft();
        assert_eq!(draft.to_paste, None, "{}", draft.url.len());
        assert!(draft.url.starts_with(
            "https://github.com/SecretLUL/WinMedic/issues/new?template=bug_report.yml&title=Crash%3A%20the%20count"
        ));
        assert!(
            draft
                .url
                .contains("&extra=%60%60%60text%0AWinMedic%200.11.0%20panicked")
        );
        assert_eq!(validate_issue_url(&draft.url), Ok(()));
    }

    /// The ids, labels and dropdown options a report fills in are the ones
    /// the form has: GitHub drops a value whose field or option it does not
    /// know.
    #[test]
    fn a_report_fills_the_fields_the_form_has() {
        let form =
            include_str!("../../.github/ISSUE_TEMPLATE/bug_report.yml").replace("\r\n", "\n");
        for id in [
            "what-happened",
            "reproduce",
            "version",
            "windows-build",
            "mode",
            "extra",
        ] {
            let label = label(id);
            assert!(form.contains(&format!("id: {id}\n")), "{id}");
            if id != "extra" {
                assert!(
                    form.contains(&format!(
                        "id: {id}\n    attributes:\n      label: {label}\n"
                    )),
                    "{id}: {label}"
                );
            }
        }
        for mode in ["window", "--scan", "--auto-fix", "--dry-run", "helper"] {
            let crash = Crash {
                mode: Some(mode.to_string()),
                ..Crash::from_crash_log(&written()).unwrap()
            };
            let report = Report::of(&crash, &identity(), "unused");
            let (_, option) = report.fields.iter().find(|(id, _)| *id == "mode").unwrap();
            assert!(form.contains(&format!("        - {option}\n")), "{option}");
        }
    }

    #[test]
    fn the_preview_names_each_field_as_the_form_does() {
        let crash = Crash::from_crash_log(&written()).unwrap();
        let preview = Report::of(&crash, &identity(), "unused").preview();
        assert!(
            preview.starts_with(
                "Title: Crash: the count the repair read\n\n\
             What happened: WinMedic ran into an error of its own: the count the repair read\n\
             Steps to reproduce: Not known. WinMedic wrote the crash log below.\n\
             WinMedic version: WinMedic 0.11.0\n\
             Windows version and build: Windows 11 Pro 25H2, build 26200.9550\n\
             How was it running?: Desktop window (GUI)\n\
             \n\
             Anything else:\n\
             WinMedic 0.11.0 panicked\n"
            ),
            "{preview}"
        );
    }

    #[test]
    fn a_crash_windows_logged_takes_this_windows_and_no_mode() {
        let events = parse_events(&decode_output(OWN_CRASH));
        let crash = Crash::from_event(&events[0]).unwrap();
        let report = Report::of(&crash, &identity(), "Windows 11 Pro 25H2, build 26200.9550");
        assert!(report.fields.iter().all(|(name, _)| *name != "mode"));
        assert!(report.fields.contains(&(
            "windows-build",
            "Windows 11 Pro 25H2, build 26200.9550".to_string()
        )));
    }

    #[test]
    fn a_log_too_long_for_the_url_goes_to_the_clipboard() {
        let mut crash = Crash::from_crash_log(&written()).unwrap();
        crash.log.push_str(&"  winmedic.exe+0x1a2b3c\n".repeat(200));
        let draft = Report::of(&crash, &identity(), "unused").draft();

        let pasted = draft.to_paste.unwrap();
        assert!(pasted.starts_with("```text\nWinMedic 0.11.0 panicked\n"));
        assert!(draft.url.len() <= MAX_URL_LEN);
        assert!(
            draft
                .url
                .contains("&extra=The%20crash%20log%20is%20on%20the%20clipboard")
        );
        assert_eq!(validate_issue_url(&draft.url), Ok(()));
    }

    #[test]
    fn only_winmedics_bug_report_form_is_opened() {
        for url in [
            "https://github.com/SecretLUL/WinMedic/releases/tag/v0.11.0",
            "https://github.com/SecretLUL/WinMedic/issues/new?title=a b",
            "https://github.com/SecretLUL/WinMedic/issues/new?title=a\"&cmd",
            "https://github.com/someone/else/issues/new?title=x",
            "http://github.com/SecretLUL/WinMedic/issues/new?title=x",
        ] {
            assert!(validate_issue_url(url).is_err(), "{url}");
        }
        let long = format!("{ISSUE_URL_PREFIX}title={}", "a".repeat(MAX_URL_LEN));
        assert!(validate_issue_url(&long).is_err());
    }

    #[test]
    fn huge_summary_and_version_still_produce_valid_bounded_url() {
        let mut crash = Crash::from_crash_log(&written()).unwrap();
        // Punctuation and multi-byte UTF-8 expand 3x-12x when percent-encoded.
        crash.summary = "Ü!@#$%^&*()[]{}|;:'\",.<>?/ ".repeat(120);
        crash.version = "0.19.0-".to_string() + &"x".repeat(300);
        let draft = Report::of(&crash, &identity(), "unused").draft();

        assert!(
            draft.url.len() <= MAX_URL_LEN,
            "fallback URL exceeded MAX_URL_LEN: {}",
            draft.url.len()
        );
        assert!(draft.to_paste.is_some());
        assert_eq!(validate_issue_url(&draft.url), Ok(()));
    }

    #[test]
    fn scrub_generic_user_paths_never_panics_on_non_ascii_drive_paths() {
        for sample in [
            r"D:\Папка\app.exe",
            r"D:\データ\tool.exe",
            r"C:\TempÜ\x.exe",
        ] {
            assert_eq!(scrub_generic_user_paths(sample), sample);
        }
    }

    #[test]
    fn scrub_for_sharing_redacts_sids_escaped_paths_spaced_profiles_urls_and_domain() {
        let id = Identity {
            profile: r"C:\Users\ammar".to_string(),
            user: "AmmarAdmin".to_string(),
            computer: "DEV-BOX".to_string(),
            domain: "CONTOSO".to_string(),
        };
        let raw = concat!(
            r#"Debug path: "C:\\Users\\ammar\\AppData\\Local\\Temp\\x" and "D:\\Users\\OtherUser\\file""#,
            "\nProfileList\\S-1-5-21-3623811015-3361044348-30300820-1001.bak (ProfileImagePath=C:\\Users\\John Doe)",
            "\nAutoConfigURL: https://alice:secret@proxy.corp.local/wpad.pac?token=abc123",
            "\nUser: CONTOSO\\AmmarAdmin on C:\\Users\\Jane on DEV-BOX",
        );
        let scrubbed = id.scrub_for_sharing(raw);
        assert!(!scrubbed.contains("ammar"), "{scrubbed}");
        assert!(!scrubbed.contains("OtherUser"), "{scrubbed}");
        assert!(!scrubbed.contains("3623811015"), "{scrubbed}");
        assert!(scrubbed.contains("<SID>.bak"), "{scrubbed}");
        assert!(!scrubbed.contains("John"), "{scrubbed}");
        assert!(!scrubbed.contains("Doe"), "{scrubbed}");
        assert!(!scrubbed.contains("alice:secret"), "{scrubbed}");
        assert!(!scrubbed.contains("token=abc123"), "{scrubbed}");
        assert!(
            scrubbed.contains("https://<redacted>@proxy.corp.local/wpad.pac?<redacted>"),
            "{scrubbed}"
        );
        assert!(!scrubbed.contains("CONTOSO"), "{scrubbed}");
        assert!(scrubbed.contains("<domain>\\<user>"), "{scrubbed}");
        assert!(
            scrubbed.contains("C:\\Users\\<user> on <computer>"),
            "{scrubbed}"
        );
    }

    #[test]
    fn report_of_uses_strict_sharing_redaction_for_public_github_issues() {
        let mut crash = Crash::from_crash_log(&written()).unwrap();
        crash.summary = r#"panicked at "C:\\Users\\OtherPerson\\file.rs""#.to_string();
        crash.log = "C:/Users/AnotherUser/Downloads\nS-1-5-21-111-222-333-1001".to_string();
        let report = Report::of(&crash, &identity(), "Windows 11");
        assert!(!report.title.contains("OtherPerson"), "{}", report.title);
        assert!(!report.log.contains("AnotherUser"), "{}", report.log);
        assert!(!report.log.contains("S-1-5-21-111"), "{}", report.log);
    }

    #[test]
    fn profile_replacement_respects_path_boundaries_and_does_not_leak_other_usernames() {
        let id = Identity {
            profile: r"C:\Users\john".to_string(),
            user: "john".to_string(),
            computer: "WORKSTATION-1".to_string(),
            domain: String::new(),
        };

        // Exact profile match is replaced cleanly.
        assert_eq!(
            id.scrub_for_sharing(r"C:\Users\john\AppData\Local\Temp\file.log"),
            r"%USERPROFILE%\AppData\Local\Temp\file.log"
        );
        assert_eq!(
            id.scrub_for_sharing(r"Profile is C:\Users\john."),
            r"Profile is %USERPROFILE%."
        );

        // Other usernames sharing the `john` prefix must NOT become
        // `%USERPROFILE%Smith` or `<user>.surname`, which previously leaked
        // `Smith` / `.surname`.
        for (input, expected, forbidden) in [
            (
                r"C:\Users\JohnSmith\AppData\Local\Temp",
                r"C:\Users\<user>\AppData\Local\Temp",
                "Smith",
            ),
            (
                r"C:\Users\john.surname\Documents\notes.txt",
                r"C:\Users\<user>\Documents\notes.txt",
                "surname",
            ),
            (
                r"C:\Users\john-admin\Desktop\tool.exe",
                r"C:\Users\<user>\Desktop\tool.exe",
                "admin",
            ),
            (
                r"C:/Users/JohnSmith/AppData/file",
                r"C:/Users/<user>/AppData/file",
                "Smith",
            ),
            (
                r#""C:\\Users\\john.surname\\file""#,
                r#""C:\\Users\\<user>\\file""#,
                "surname",
            ),
            (
                r"C:\Users\John Doe\Desktop\x",
                r"C:\Users\<user>\Desktop\x",
                "Doe",
            ),
            (
                r"ProfileImagePath=C:\Users\John Doe)",
                r"ProfileImagePath=C:\Users\<user>)",
                "Doe",
            ),
            (
                r"still in C:\Users\John Doe.",
                r"still in C:\Users\<user>.",
                "Doe",
            ),
            (
                r"ProfileImagePath=C:\Users\John Doe",
                r"ProfileImagePath=C:\Users\<user>",
                "Doe",
            ),
            (
                r"C:\Users\john.bak\AppData",
                r"C:\Users\<user>.bak\AppData",
                "john",
            ),
        ] {
            let scrubbed = id.scrub_for_sharing(input);
            assert_eq!(scrubbed, expected, "input: {input}");
            assert!(
                !scrubbed.contains(forbidden),
                "leaked {forbidden} in {scrubbed}"
            );
            // Idempotency check.
            assert_eq!(
                id.scrub_for_sharing(&scrubbed),
                expected,
                "not idempotent: {scrubbed}"
            );
        }

        // Plain `scrub` also leaves `C:\Users\JohnSmith\AppData` intact rather
        // than corrupting it into `%USERPROFILE%Smith\AppData`.
        assert_eq!(
            id.scrub(r"C:\Users\JohnSmith\AppData and C:\Users\john\AppData"),
            r"C:\Users\JohnSmith\AppData and %USERPROFILE%\AppData"
        );
    }

    #[test]
    fn scrub_generic_user_paths_handles_multibyte_utf8_across_byte_six() {
        // Multi-byte UTF-8 chars straddling byte index 6 (`ä` at 5..7, `á` at 5..7)
        // must never panic on the `<user>` idempotency prefix check.
        for (input, expected) in [
            (r"C:\Users\Matthäus\AppData", r"C:\Users\<user>\AppData"),
            (r"C:\Users\Nicolás\Desktop", r"C:\Users\<user>\Desktop"),
            (
                r"C:\Users\Matthäus.bak\AppData",
                r"C:\Users\<user>.bak\AppData",
            ),
            ("C:/Users/Matthäus/file", "C:/Users/<user>/file"),
            (
                r#""C:\\Users\\Nicolás\\file""#,
                r#""C:\\Users\\<user>\\file""#,
            ),
        ] {
            let scrubbed = scrub_generic_user_paths(input);
            assert_eq!(scrubbed, expected, "input: {input}");
            assert_eq!(
                scrub_generic_user_paths(&scrubbed),
                expected,
                "not idempotent: {scrubbed}"
            );
        }

        let id = Identity {
            profile: r"C:\Users\Matthäus".to_string(),
            user: "Matthäus".to_string(),
            computer: "DEV-BOX".to_string(),
            domain: String::new(),
        };
        let raw = r"Active C:\Users\Matthäus\AppData and temp C:\Users\Matthäus.bak\AppData";
        let expected = r"Active %USERPROFILE%\AppData and temp C:\Users\<user>.bak\AppData";
        let scrubbed = id.scrub_for_sharing(raw);
        assert_eq!(scrubbed, expected);
        assert_eq!(id.scrub_for_sharing(&scrubbed), expected);
    }
}
