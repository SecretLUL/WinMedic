//! WinMedic crash discovery, privacy redaction, and GitHub issue URL builder.

use crate::utils::event_xml::{EventRecord, event_query};
use chrono::{DateTime, Utc};

pub const ISSUE_URL_PREFIX: &str = "https://github.com/SecretLUL/WinMedic/issues/new?";
/// Below Windows' 2083-char `INTERNET_MAX_URL_LENGTH` limit so URLs are not truncated.
pub const MAX_URL_LEN: usize = 2000;
const LOOKBACK_DAYS: u64 = 30;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub when: DateTime<Utc>,
    pub summary: String,
    pub version: String,
    pub windows: Option<String>,
    pub mode: Option<String>,
    pub log: String,
}

impl Crash {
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
        let frame = match u64::from_str_radix(crash.offset, 16).ok() {
            Some(offset) => format!("{}+{offset:#x}", crash.module),
            None => crash.module.to_string(),
        };
        let log = format!(
            "WinMedic {} stopped\nTime: {}\nProgram: {app}\nException: {}\n\n\
             Stack (return addresses; scripts/resolve-crash-log.ps1 and the release's PDB resolve them):\n  {frame}\n",
            crash.app_version,
            when.format("%Y-%m-%d %H:%M:%S UTC"),
            crash.exception,
        );
        Some(Self {
            when,
            summary: format!("Exception {} in {frame}", crash.exception),
            version: crash.app_version.to_string(),
            windows: None,
            mode: None,
            log,
        })
    }
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    pub profile: String,
    pub user: String,
    pub computer: String,
    pub domain: String,
}

impl Identity {
    pub fn of_this_pc() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        Self {
            profile: var("USERPROFILE"),
            user: var("USERNAME"),
            computer: var("COMPUTERNAME"),
            domain: var("USERDOMAIN"),
        }
    }

    /// Redact profile paths, other `Users\<account>` paths, computer, domain, user, SIDs, and URL secrets.
    pub fn scrub_for_sharing(&self, text: &str) -> String {
        let mut out = replace_path_prefix_ignoring_case(text, &self.profile, "%USERPROFILE%");
        if self.profile.contains('\\') {
            out = replace_path_prefix_ignoring_case(
                &out,
                &self.profile.replace('\\', "/"),
                "%USERPROFILE%",
            );
            out = replace_path_prefix_ignoring_case(
                &out,
                &self.profile.replace('\\', r"\\"),
                "%USERPROFILE%",
            );
        }
        // Scrub generic user paths before bare username so `john.surname` becomes `<user>`, not `<user>.surname`.
        out = scrub_generic_user_paths(&out);
        out = replace_ignoring_case(&out, &self.computer, "<computer>", true);
        let domain = self.domain.trim();
        if domain.len() >= 2
            && !domain.eq_ignore_ascii_case(&self.computer)
            && !["WORKGROUP", "NT AUTHORITY", "BUILTIN"]
                .iter()
                .any(|d| domain.eq_ignore_ascii_case(d))
        {
            out = replace_ignoring_case(&out, domain, "<domain>", true);
        }
        out = replace_ignoring_case(&out, &self.user, "<user>", true);
        scrub_url_secrets(&scrub_sids(&out))
    }
}

const BUILTIN_USER_FOLDERS: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "<user>",
    "%userprofile%",
];

const PROSE_STOPS: &[&str] = &[
    "on", "in", "at", "to", "for", "from", "with", "by", "of", "and", "or", "is", "was", "are",
    "has", "have", "when", "while", "after", "before", "still", "because", "that", "which",
    "cannot", "could", "did", "does", "failed", "not", "uses", "using", "found", "detected",
];

fn match_users_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    if i + 2 >= bytes.len()
        || !bytes[i].is_ascii_alphabetic()
        || bytes[i + 1] != b':'
        || (i > 0 && bytes[i - 1].is_ascii_alphanumeric())
    {
        return None;
    }
    let (sep_len, escaped) = if i + 3 < bytes.len() && &bytes[i + 2..i + 4] == b"\\\\" {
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
    if escaped {
        (&bytes[users_end..users_end + 2] == b"\\\\").then_some(users_end + 2)
    } else {
        matches!(bytes[users_end], b'\\' | b'/').then_some(users_end + 1)
    }
}

fn trailing_user_segment(raw_seg: &str) -> &str {
    let trimmed = raw_seg.trim_end_matches(['.', ':', '!', ' ']);
    if !trimmed.contains(char::is_whitespace) {
        return trimmed;
    }
    let (mut end, mut words, mut idx) = (0usize, 0usize, 0usize);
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
        let clean = trimmed[start..idx].trim_end_matches(['.', ':', '!']);
        if words > 0 && PROSE_STOPS.iter().any(|s| clean.eq_ignore_ascii_case(s)) {
            break;
        }
        end = idx;
        words += 1;
    }
    trimmed[..end].trim_end_matches(['.', ':', '!', ' '])
}

fn is_user_segment_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '\\' | '/' | '"' | '\'' | '`' | '\n' | '\r' | '\t' | ',' | ';' | ')' | ']' | '}' | '>'
    )
}

fn redact_user_segment(rest: &str) -> Option<(usize, Option<&str>)> {
    // Keep `<user>` idempotent even though `>` is a delimiter.
    if rest
        .as_bytes()
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"<user>"))
    {
        return Some((6, None));
    }
    let seg_len = rest
        .char_indices()
        .find(|&(_, ch)| is_user_segment_delimiter(ch))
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
    if seg.is_empty()
        || BUILTIN_USER_FOLDERS
            .iter()
            .any(|&b| seg.eq_ignore_ascii_case(b))
    {
        return None;
    }
    // Preserve `.bak` suffix for temp-profile diagnostics.
    let suffix = seg
        .rfind('.')
        .map(|dot| &seg[dot..])
        .filter(|ext| ext.eq_ignore_ascii_case(".bak"))
        .unwrap_or("");
    Some((seg.len(), Some(suffix)))
}

pub fn scrub_generic_user_paths(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(prefix_end) = match_users_prefix(bytes, i)
            && let Some((consumed, suffix)) = redact_user_segment(&text[prefix_end..])
        {
            match suffix {
                None => out.push_str(&text[i..prefix_end + consumed]),
                Some(ext) => {
                    out.push_str(&text[i..prefix_end]);
                    out.push_str("<user>");
                    out.push_str(ext);
                }
            }
            i = prefix_end + consumed;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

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
            let (mut j, mut groups) = (i + PREFIX.len(), 0usize);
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

pub fn scrub_url_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let scheme_len = [b"https://".as_slice(), b"http://", b"ftp://"]
            .into_iter()
            .find(|s| {
                bytes
                    .get(i..i + s.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(s))
            })
            .map(<[u8]>::len);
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
        return after[1..].chars().next().is_none_or(|c| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}' | '>')
        });
    }
    if next == ' ' {
        let after_space = after.trim_start_matches(' ');
        if after_space.is_empty() {
            return true;
        }
        let next_token = after_space.split(char::is_whitespace).next().unwrap_or("");
        if next_token.contains(['\\', '/']) {
            return false;
        }
        let clean = next_token
            .trim_end_matches(['.', ':', '!', '?', ',', ';', ')', ']', '}', '>', '"', '\'']);
        if !clean.is_empty()
            && !PROSE_STOPS.iter().any(|s| clean.eq_ignore_ascii_case(s))
            && (after_space.len() == next_token.len()
                || next_token.ends_with(['.', ':', '!', ')', ']', '}', '>', '"', '\'']))
        {
            return false;
        }
        return true;
    }
    false
}

fn is_word_char(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

// Walks `text` char-by-char so case-folding length changes (e.g. Turkish `İ`) never break indices.
fn replace_ignoring_case_if(
    text: &str,
    needle: &str,
    with: &str,
    mut boundary: impl FnMut(&str, &str) -> bool,
) -> String {
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    if needle_lower.is_empty() {
        return text.to_string();
    }
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut at) = (0, 0);
    while at < chars.len() {
        if let Some(length) = matches_at(&chars[at..], &needle_lower) {
            let start = chars[at].0;
            let end = chars.get(at + length).map_or(text.len(), |(off, _)| *off);
            if boundary(&text[..start], &text[end..]) {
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

fn replace_path_prefix_ignoring_case(text: &str, needle: &str, with: &str) -> String {
    replace_ignoring_case_if(text, needle, with, |before, after| {
        !is_word_char(before.chars().last()) && is_path_prefix_end_boundary(needle, after)
    })
}

pub(crate) fn replace_ignoring_case(
    text: &str,
    needle: &str,
    with: &str,
    whole_word: bool,
) -> String {
    replace_ignoring_case_if(text, needle, with, |before, after| {
        !whole_word || (!is_word_char(before.chars().last()) && !is_word_char(after.chars().next()))
    })
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueDraft {
    pub url: String,
    pub to_paste: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub title: String,
    pub fields: Vec<(&'static str, String)>,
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
        let mut fields = vec![
            (
                "what-happened",
                format!(
                    "WinMedic ran into an error of its own: {}",
                    truncate(&summary, 240)
                ),
            ),
            (
                "reproduce",
                "Not known. WinMedic wrote the crash log below.".to_string(),
            ),
            (
                "version",
                format!("WinMedic {}", truncate(&crash.version, 64)),
            ),
            (
                "windows-build",
                truncate(
                    &identity.scrub_for_sharing(crash.windows.as_deref().unwrap_or(windows_now)),
                    128,
                ),
            ),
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

    pub fn preview(&self) -> String {
        let mut text = format!("Title: {}\n\n", self.title);
        for (field, value) in &self.fields {
            text.push_str(&format!("{}: {value}\n", label(field)));
        }
        text.push_str("\nAnything else:\n");
        text.push_str(&self.log);
        text
    }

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
            let mut trimmed = self.clone();
            for max_chars in [120, 60, 30, 10] {
                for (name, value) in &mut trimmed.fields {
                    if matches!(*name, "what-happened" | "windows-build" | "version") {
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

/// Open the validated bug-report URL directly via `explorer.exe` (no shell interpretation).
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

    const OWN_CRASH: &[u8] =
        include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000_winmedic.bin");
    const OTHERS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");

    fn written() -> String {
        Written {
            time: FixedOffset::east_opt(2 * 3600).unwrap().with_ymd_and_hms(2026, 10, 13, 0, 11, 49).unwrap(),
            version: "0.11.0".into(),
            windows: "Windows 11 Pro 25H2, build 26200.9550".into(),
            mode: "window".into(),
            thread: "tokio-rt-worker".into(),
            running: Some(r#"repair 'temp_files' of storage, at "Deleting C:\Users\AMMAR-PC\AppData\Local\Temp\x""#.into()),
            location: r"src\modules\storage.rs:120:9".into(),
            message: "the count the repair read".into(),
            stack: vec!["winmedic-v0.11.0.exe+0x38772".into()],
        }
        .render()
    }

    fn identity() -> Identity {
        Identity {
            profile: r"C:\Users\AMMAR-PC".into(),
            user: "AMMAR-PC".into(),
            computer: "DESKTOP-416752K".into(),
            domain: String::new(),
        }
    }

    #[test]
    fn event_and_crash_log_parsing_and_filtering() {
        let own = parse_events(&decode_output(OWN_CRASH));
        let crash = Crash::from_event(&own[0]).unwrap();
        assert_eq!(crash.summary, "Exception c0000409 in winmedic.exe+0x1035");
        assert_eq!(crash.version, "0.0.0.0");
        assert!(crash.log.contains("\n  winmedic.exe+0x1035\n"));
        assert_eq!(
            own_crashes_query()[2],
            "/q:*[System[Provider[@Name='Application Error'] and EventID=1000 and TimeCreated[timediff(@SystemTime) <= 2592000000]]]"
        );

        let unnamed = parse_events(include_str!(
            "../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml"
        ));
        let parsed: Vec<Crash> = unnamed.iter().filter_map(Crash::from_event).collect();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].summary,
            "Exception c0000409 in winmedic-v0.12.0.exe+0x9a3b1c"
        );
        assert_eq!(parsed[0].version, "0.12.0.0");

        let others = parse_events(&decode_output(OTHERS));
        assert!(!others.is_empty() && others.iter().all(|e| Crash::from_event(e).is_none()));

        let log = Crash::from_crash_log(&written()).unwrap();
        assert_eq!(
            (log.version.as_str(), log.mode.as_deref()),
            ("0.11.0", Some("window"))
        );
        assert!(Crash::from_crash_log("not a crash log").is_none());

        let mut all_events = own;
        all_events.extend(others);
        let logs = [written()];
        let all = crashes_since(&logs, &all_events, DateTime::<Utc>::MIN_UTC);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].summary, "Exception c0000409 in winmedic.exe+0x1035");
        assert_eq!(
            crashes_since(
                &logs,
                &all_events,
                Utc.with_ymd_and_hms(2026, 10, 12, 22, 20, 0).unwrap()
            )
            .len(),
            1
        );
        assert!(
            crashes_since(
                &logs,
                &all_events,
                Utc.with_ymd_and_hms(2026, 10, 12, 23, 0, 0).unwrap()
            )
            .is_empty()
        );
    }

    #[test]
    fn scrub_for_sharing_redacts_identity_sids_urls_and_respects_boundaries() {
        let id = Identity {
            profile: r"C:\Users\ammar".into(),
            user: "AmmarAdmin".into(),
            computer: "DEV-BOX".into(),
            domain: "CONTOSO".into(),
        };
        let raw = concat!(
            r#"Path "C:\\Users\\ammar\\x" and "D:\\Users\\OtherUser\\file""#,
            "\nS-1-5-21-3623811015-3361044348-30300820-1001.bak (ProfileImagePath=C:\\Users\\John Doe)",
            "\nhttps://alice:secret@proxy.corp.local/wpad.pac?token=abc123 CONTOSO\\AmmarAdmin on DEV-BOX",
        );
        let s = id.scrub_for_sharing(raw);
        for leaked in [
            "ammar",
            "OtherUser",
            "3623811015",
            "John",
            "Doe",
            "alice:secret",
            "token=abc123",
            "CONTOSO",
            "DEV-BOX",
        ] {
            assert!(!s.contains(leaked), "leaked {leaked} in {s}");
        }
        assert!(s.contains("<SID>.bak") && s.contains("<domain>\\<user> on <computer>"));
        let short = Identity {
            user: "Win".into(),
            ..Identity::default()
        };
        assert_eq!(
            short.scrub_for_sharing("Win runs Windows"),
            "<user> runs Windows"
        );

        let john = Identity {
            profile: r"C:\Users\john".into(),
            user: "john".into(),
            computer: "PC".into(),
            domain: String::new(),
        };
        for (input, expected) in [
            (
                r"C:\Users\john\AppData\Temp\f",
                r"%USERPROFILE%\AppData\Temp\f",
            ),
            (r"C:\Users\JohnSmith\AppData", r"C:\Users\<user>\AppData"),
            (r"C:\Users\john.surname\Docs", r"C:\Users\<user>\Docs"),
            (r"C:\Users\John Doe\Desktop\x", r"C:\Users\<user>\Desktop\x"),
            (r"C:\Users\Matthäus\AppData", r"C:\Users\<user>\AppData"),
            (r"D:\Папка\app.exe", r"D:\Папка\app.exe"),
        ] {
            let out = john.scrub_for_sharing(input);
            assert_eq!(out, expected, "{input}");
            assert_eq!(john.scrub_for_sharing(&out), expected, "idem={out}");
        }
        let ibrahim = Identity {
            profile: "C:\\Users\\\u{130}brahim".into(),
            user: "\u{130}brahim".into(),
            computer: "PC-1".into(),
            domain: String::new(),
        };
        assert_eq!(
            ibrahim.scrub_for_sharing(
                "C:\\USERS\\\u{130}BRAHIM\\D, \u{130}brahim on pc-1 300\u{212a}"
            ),
            "%USERPROFILE%\\D, <user> on <computer> 300\u{212a}"
        );
    }

    #[test]
    fn report_draft_matches_issue_template_and_bounds_url() {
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
            assert!(form.contains(&format!("id: {id}\n")), "{id}");
        }
        for mode in ["window", "--scan", "--auto-fix", "--dry-run", "helper"] {
            let c = Crash {
                mode: Some(mode.into()),
                ..Crash::from_crash_log(&written()).unwrap()
            };
            let r = Report::of(&c, &identity(), "unused");
            let (_, opt) = r.fields.iter().find(|(id, _)| *id == "mode").unwrap();
            assert!(form.contains(&format!("        - {opt}\n")), "{opt}");
        }
        let crash = Crash::from_crash_log(&written()).unwrap();
        let report = Report::of(&crash, &identity(), "unused");
        assert!(report.log.contains(r"%USERPROFILE%") && !report.preview().contains("AMMAR-PC"));
        let draft = report.draft();
        assert_eq!(draft.to_paste, None);
        assert_eq!(validate_issue_url(&draft.url), Ok(()));
        let mut huge = crash;
        huge.summary = "Ü!@#$%^&*()[]{}|;:'\",.<>?/ ".repeat(120);
        huge.log.push_str(&"  winmedic.exe+0x1a2b3c\n".repeat(200));
        let hd = Report::of(&huge, &identity(), "unused").draft();
        assert!(hd.to_paste.is_some() && hd.url.len() <= MAX_URL_LEN);
        assert_eq!(validate_issue_url(&hd.url), Ok(()));
        for bad in [
            "https://github.com/SecretLUL/WinMedic/releases/tag/v0.11.0",
            "http://github.com/SecretLUL/WinMedic/issues/new?title=x",
        ] {
            assert!(validate_issue_url(bad).is_err());
        }
    }
}
