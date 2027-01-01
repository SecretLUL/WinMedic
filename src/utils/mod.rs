pub mod acl;
pub mod admin;
pub mod cmd;
pub mod cmd_mock;
pub mod console;
pub mod crash_log;
pub mod crash_report;
pub mod debug_log;
pub mod decode;
pub mod error;
pub mod event_xml;
pub mod fs_stats;
pub mod job;
pub mod known_folders;
pub mod legacy_registrations;
pub mod pnp;
pub mod progress;
pub mod registry;
pub mod self_remove;
pub mod service;
pub mod static_facts;
pub mod system_info;
#[cfg(test)]
pub mod test_guard;
pub mod test_tmp;
pub mod updater;
pub mod usage_data;

/// Machine-wide `%VAR%` allowlist safe to expand in elevated scans (never per-user profile vars).
const MACHINE_WIDE_ENV_VARS: &[&str] = &[
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

/// Strip Windows `\\?\UNC\`, `\\?\<drive>:`, and `\\.\<drive>:` prefixes.
pub fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(prefix) = raw.get(..8)
        && prefix.eq_ignore_ascii_case(r"\\?\UNC\")
    {
        return format!(r"\\{}", &raw[8..]);
    }
    if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
    {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return rest.to_string();
        }
    }
    raw.to_string()
}

/// Expand allowlisted machine-wide `%VAR%` tokens using Win32 `windows_root()` for
/// `SystemRoot`/`windir`; returns `None` if an unclosed, per-user, or unset variable appears.
pub fn expand_machine_wide_vars(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('%')?;
        let var = &after[..end];
        if var.eq_ignore_ascii_case("SystemRoot") || var.eq_ignore_ascii_case("windir") {
            out.push_str(&cmd::windows_root().to_string_lossy());
        } else if MACHINE_WIDE_ENV_VARS
            .iter()
            .any(|n| n.eq_ignore_ascii_case(var))
        {
            out.push_str(&std::env::var(var).ok()?);
        } else {
            return None;
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Parse a decimal or `0x`-prefixed hexadecimal unsigned integer.
pub fn parse_u64_hex_or_dec(raw: &str) -> Option<u64> {
    let t = raw.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .map_or_else(|| t.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
}

/// Truncate `text` to at most `max_chars` scalar values, appending `ellipsis` when truncated.
pub fn truncate_chars(text: &str, max_chars: usize, ellipsis: &str) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let e_len = ellipsis.chars().count();
    let mut out: String = text.chars().take(max_chars.saturating_sub(e_len)).collect();
    if max_chars >= e_len {
        out.push_str(ellipsis);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_path_number_and_truncate_helpers() {
        for (inp, want) in [
            (r"\\?\C:\Windows", r"C:\Windows"),
            (r"\\.\D:\foo", r"D:\foo"),
            (r"\\?\unc\srv\share", r"\\srv\share"),
            (r"\\?\Volume{123}\", r"\\?\Volume{123}\"),
        ] {
            assert_eq!(strip_verbatim_prefix(inp), want, "{inp}");
        }
        assert!(expand_machine_wide_vars(r"%SystemRoot%\System32\cmd.exe").is_some());
        assert_eq!(expand_machine_wide_vars(r"%USERPROFILE%\app.exe"), None);
        assert_eq!(expand_machine_wide_vars(r"%SystemRoot\unclosed"), None);
        for (inp, want) in [
            ("42", Some(42)),
            (" 0x1A ", Some(26)),
            ("0Xff", Some(255)),
            ("nope", None),
        ] {
            assert_eq!(parse_u64_hex_or_dec(inp), want, "{inp}");
        }
        for (s, max, el, want) in [
            ("hello", 5, "...", "hello"),
            ("hello world", 8, "...", "hello..."),
            ("hello", 3, "…", "he…"),
            ("hello", 0, "…", ""),
            ("hello", 2, "...", ""),
        ] {
            assert_eq!(truncate_chars(s, max, el), want, "{s}/{max}");
        }
    }
}
