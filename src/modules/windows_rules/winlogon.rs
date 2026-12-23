//! Shared `Winlogon\Shell` and `Winlogon\Userinit` validation and default rules
//! for both online (`C:\Windows`) and offline WinRE (`SOFTWARE` hive) targets.

use super::expand_system_root;
use std::path::Path;

/// Subkey path under `HKLM\SOFTWARE` (or an offline mounted `SOFTWARE` hive).
pub const WINLOGON_SUBKEY: &str = r"Microsoft\Windows NT\CurrentVersion\Winlogon";

/// Full online registry key path for Winlogon.
pub const WINLOGON_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

/// Default Windows desktop shell restored when repairing `Winlogon\Shell`.
pub const DEFAULT_WINLOGON_SHELL: &str = "explorer.exe";

/// Canonical default `Winlogon\Userinit` value for an offline Windows
/// installation. Even when mounted as `D:\Windows` in WinRE, Windows boots
/// itself as `C:\Windows`, retaining `C:\Windows\system32\userinit.exe,`
/// (including the trailing comma).
pub const DEFAULT_WINLOGON_USERINIT: &str = r"C:\Windows\system32\userinit.exe,";

/// Whether validation targets a live OS with a known `windows_root` or an
/// offline hive whose boot-time drive letter may be any ASCII drive letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinlogonTarget<'a> {
    Online { windows_root: &'a Path },
    Offline,
}

/// Default `Winlogon\Userinit` value for `target`, e.g.
/// `C:\Windows\system32\userinit.exe,`.
pub fn default_winlogon_userinit(target: WinlogonTarget<'_>) -> String {
    match target {
        WinlogonTarget::Online { windows_root } => {
            let root = windows_root
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_string();
            format!(r"{root}\system32\userinit.exe,")
        }
        WinlogonTarget::Offline => DEFAULT_WINLOGON_USERINIT.to_string(),
    }
}

fn matches_any_drive_windows_suffix(normalized_lower: &str, suffix_after_drive: &str) -> bool {
    let bytes = normalized_lower.as_bytes();
    bytes.len() == 1 + suffix_after_drive.len()
        && bytes[0].is_ascii_alphabetic()
        && &normalized_lower[1..] == suffix_after_drive
}

fn is_standard_userinit_segment(segment: &str, target: WinlogonTarget<'_>) -> bool {
    let trimmed = segment.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains(';') {
        return false;
    }

    let normalized = trimmed.replace('/', "\\");
    if normalized.eq_ignore_ascii_case("userinit.exe")
        || normalized.eq_ignore_ascii_case("userinit")
        || normalized.eq_ignore_ascii_case(r"system32\userinit.exe")
        || normalized.eq_ignore_ascii_case(r"%systemroot%\system32\userinit.exe")
        || normalized.eq_ignore_ascii_case(r"%windir%\system32\userinit.exe")
    {
        return true;
    }

    match target {
        WinlogonTarget::Online { windows_root } => {
            let expected_full = format!(
                r"{}\system32\userinit.exe",
                windows_root
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
            );
            let expanded = expand_system_root(&normalized, windows_root).replace('/', "\\");
            expanded.eq_ignore_ascii_case(&expected_full)
        }
        WinlogonTarget::Offline => matches_any_drive_windows_suffix(
            &normalized.to_ascii_lowercase(),
            r":\windows\system32\userinit.exe",
        ),
    }
}

/// Whether `raw` contains Windows' standard `userinit.exe` entry so sign-in
/// succeeds without an immediate logoff loop.
///
/// Rejects empty values, semicolon-chained commands, UNC shares, and paths
/// outside the target's `Windows\System32` directory.
pub fn is_valid_winlogon_userinit(raw: &str, target: WinlogonTarget<'_>) -> bool {
    raw.split(',')
        .any(|segment| is_standard_userinit_segment(segment, target))
}

/// Whether `raw` is Windows' standard `explorer.exe` desktop shell with no
/// chained commands or extra executables.
pub fn is_default_winlogon_shell(raw: &str, target: WinlogonTarget<'_>) -> bool {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains(',') || trimmed.contains(';') {
        return false;
    }

    let normalized = trimmed.replace('/', "\\");
    if normalized.eq_ignore_ascii_case("explorer.exe")
        || normalized.eq_ignore_ascii_case("explorer")
        || normalized.eq_ignore_ascii_case(r"%systemroot%\explorer.exe")
        || normalized.eq_ignore_ascii_case(r"%windir%\explorer.exe")
    {
        return true;
    }

    match target {
        WinlogonTarget::Online { windows_root } => {
            let expected = format!(
                r"{}\explorer.exe",
                windows_root
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
            );
            let expanded = expand_system_root(&normalized, windows_root).replace('/', "\\");
            expanded.eq_ignore_ascii_case(&expected)
        }
        WinlogonTarget::Offline => matches_any_drive_windows_suffix(
            &normalized.to_ascii_lowercase(),
            r":\windows\explorer.exe",
        ),
    }
}
