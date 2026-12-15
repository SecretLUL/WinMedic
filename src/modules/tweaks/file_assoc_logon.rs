//! File-association hijack, Winlogon `Userinit`, and dead `AppInit_DLLs`
//! diagnostic checks and safe repairs.
//!
//! Covers four high-impact Windows traps:
//! 1. Broken `.lnk` `UserChoice` override under
//!    `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.lnk\UserChoice`
//!    (breaks all desktop and Start Menu shortcuts).
//! 2. Broken `exefile\shell\open\command` default value missing `"%1" %*`
//!    (prevents `.exe` programs from launching normally).
//! 3. Empty or corrupted `Winlogon\Userinit` missing `userinit.exe`
//!    (causes immediate sign-out / logon loops).
//! 4. Dead `AppInit_DLLs` entries under native and `WOW6432Node` Windows keys
//!    pointing to missing DLLs on local fixed drives (never flags network,
//!    removable, UNC, relative, or existing DLLs).
//!
//! Every finding is `RiskScore::High` (starts unticked) in
//! `RepairPhase::PoliciesAndServices`. `Winlogon\Userinit` and `AppInit_DLLs`
//! require a restart (`requires_reboot = true`).

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::CommandRunner;
use crate::utils::registry::{self, RegValue};
use crate::utils::system_info::{is_gone, on_fixed_drive};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const LNK_USERCHOICE_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.lnk\UserChoice";
pub const HKLM_EXEFILE_OPEN_KEY: &str = r"HKLM\SOFTWARE\Classes\exefile\shell\open\command";
pub const HKCU_EXEFILE_OPEN_KEY: &str = r"HKCU\SOFTWARE\Classes\exefile\shell\open\command";
pub const WINLOGON_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
pub const APPINIT_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
pub const APPINIT_WOW64_KEY: &str =
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows";

pub const LNK_USERCHOICE_ID: &str = "tweak_file_assoc_lnk_userchoice";
pub const EXEFILE_OPEN_ID: &str = "tweak_file_assoc_exefile_open";
pub const WINLOGON_USERINIT_ID: &str = "tweak_winlogon_userinit";
pub const APPINIT_DLLS_ID: &str = "tweak_appinit_dlls";
pub const APPINIT_DLLS_WOW64_ID: &str = "tweak_appinit_dlls_wow64";

pub const FILE_ASSOC_LOGON_NOT_CHECKED: &str = "File associations, Winlogon Userinit, or AppInit_DLLs were not fully checked: one or more registry keys could not be read.";

const EXEFILE_DEFAULT_CMD: &str = r#""%1" %*"#;

/// Whether `issue_id` belongs to this submodule.
pub(crate) fn handles_issue(issue_id: &str) -> bool {
    matches!(
        issue_id,
        LNK_USERCHOICE_ID
            | EXEFILE_OPEN_ID
            | WINLOGON_USERINIT_ID
            | APPINIT_DLLS_ID
            | APPINIT_DLLS_WOW64_ID
    )
}

async fn read_string_value(
    runner: &dyn CommandRunner,
    key: &str,
    name: &str,
) -> Result<Option<RegValue>, String> {
    if let Some(res) = runner.registry_string_values(key) {
        let values = res?;
        return Ok(values
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(name)));
    }
    registry::query_value(runner, key, name).await
}

/// Read the unnamed default `(Default)` value of `key` language-neutrally using
/// `reg.exe query <key> /ve`.
///
/// Returns `Ok(None)` if the key does not exist, `Ok(Some(None))` if the key
/// exists without a set default value, or `Ok(Some(Some(val)))` with the
/// default value. Access denied / syntax / transport errors return `Err`.
async fn query_default_value(
    runner: &dyn CommandRunner,
    key: &str,
) -> Result<Option<Option<RegValue>>, String> {
    let out = runner
        .run("reg.exe", &["query", key, "/ve"], Duration::from_secs(10))
        .await?;
    match out.exit_code {
        Some(0) => {
            let parsed = registry::parse_reg_query(&out.stdout);
            let wanted = registry::expand_hive(key);
            let found_key = parsed
                .into_iter()
                .find(|k| registry::expand_hive(&k.key).eq_ignore_ascii_case(&wanted));
            let Some(k) = found_key else {
                return Err(format!(
                    "reg query {key} /ve succeeded but returned no matching key"
                ));
            };
            Ok(Some(k.values.into_iter().next()))
        }
        Some(1)
            if !registry::is_reg_fatal_error(&out.stderr)
                && !registry::is_reg_fatal_error(&out.stdout) =>
        {
            Ok(None)
        }
        code => Err(format!(
            "reg query {key} /ve failed (exit code {code:?}): {}",
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        )),
    }
}

fn expand_system_root(raw: &str, windows_root: &Path) -> String {
    let trimmed = raw.trim();
    let root = windows_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    for var in ["%SystemRoot%", "%windir%"] {
        if trimmed
            .get(..var.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(var))
        {
            let rest = &trimmed[var.len()..];
            if rest.is_empty() || rest.starts_with(['\\', '/']) {
                return format!("{root}{}", rest.replace('/', "\\"));
            }
        }
    }
    trimmed.to_string()
}

// =============================================================================
// 1. .lnk UserChoice override
// =============================================================================

/// Evaluate `HKCU\...\FileExts\.lnk\UserChoice`.
///
/// Returns `Some(prog_id_label)` if the key exists and overrides `.lnk` away
/// from `lnkfile` (or has an empty/missing `ProgId`).
pub fn broken_lnk_userchoice(keys: Option<&[registry::RegKeyValues]>) -> Option<String> {
    let keys = keys?;
    if keys.is_empty() {
        return None;
    }
    let prog_id = registry::find(keys, LNK_USERCHOICE_KEY, "ProgId")
        .map(|v| v.data.trim())
        .unwrap_or("");
    if prog_id.eq_ignore_ascii_case("lnkfile") {
        return None;
    }
    if prog_id.is_empty() {
        Some("(empty or missing ProgId)".to_string())
    } else {
        Some(prog_id.to_string())
    }
}

fn lnk_userchoice_issue(config: &ModuleConfig, prog_id: &str) -> Issue {
    let mut steps = Vec::new();
    if config.auto_backup_registry {
        steps.push(format!(
            "Back up {LNK_USERCHOICE_KEY} to the registry backups"
        ));
    }
    steps.push(format!(r#"reg delete "{LNK_USERCHOICE_KEY}" /f"#));
    steps.push("Read the .lnk UserChoice key back and confirm it is gone".to_string());

    let mut issue = Issue::new(
        LNK_USERCHOICE_ID,
        "tweaks",
        "Shortcut (.lnk) file association is overridden by UserChoice",
        "Tweaks & Policies",
        Severity::Critical,
        RiskScore::High,
        format!(
            "A per-user UserChoice override redirects .lnk shortcuts to '{prog_id}'. When this key is present, desktop and Start Menu shortcuts open in the wrong program instead of launching their target."
        ),
        format!("{LNK_USERCHOICE_KEY}\\ProgId = {prog_id}"),
        "Back up and delete the .lnk UserChoice override key",
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    issue
}

async fn fix_lnk_userchoice(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
) -> Result<String, String> {
    let before = registry::query(runner, LNK_USERCHOICE_KEY, false).await?;
    if broken_lnk_userchoice(before.as_deref()).is_none() {
        return Ok(
            "The .lnk UserChoice override is no longer present - nothing to change.".to_string(),
        );
    }

    if config.auto_backup_registry {
        RegBackupManager::with_dir(backup_dir.to_path_buf())
            .export_key_with(
                runner,
                LNK_USERCHOICE_KEY,
                "Before removing broken .lnk UserChoice override",
            )
            .await
            .map_err(|e| {
                format!(
                    "Aborted: the registry backup of '{LNK_USERCHOICE_KEY}' failed ({e}). Nothing was changed."
                )
            })?;
    }

    let out = runner
        .run(
            "reg.exe",
            &["delete", LNK_USERCHOICE_KEY, "/f"],
            Duration::from_secs(10),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "Could not delete {LNK_USERCHOICE_KEY} (exit code {:?}): {}",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }

    let after = registry::query(runner, LNK_USERCHOICE_KEY, false).await?;
    if broken_lnk_userchoice(after.as_deref()).is_some() {
        return Err(format!(
            "{LNK_USERCHOICE_KEY} was deleted but is still present - Windows or another tool recreated it."
        ));
    }

    Ok(format!(
        "Removed the broken .lnk UserChoice override.{}",
        if config.auto_backup_registry {
            " A registry backup was taken first."
        } else {
            ""
        }
    ))
}

// =============================================================================
// 2. exefile\shell\open\command
// =============================================================================

/// Whether `raw` is Windows' canonical `"%1" %*` open command for `.exe` files.
pub fn is_valid_exefile_open_command(raw: &str) -> bool {
    let mut parts = raw.split_whitespace();
    parts.next() == Some(r#""%1""#) && parts.next() == Some("%*") && parts.next().is_none()
}

/// Whether `reg query /ve` returned a localized `(value not set)` placeholder
/// rather than an actual command override.
///
/// An empty string (`""`) is NOT unset: `reg query /ve` prints a parenthesized
/// placeholder such as `(value not set)` or `(Wert nicht festgelegt)` when no
/// default value exists, whereas empty data means `(Default)` was explicitly
/// set to `""` (which shadows `HKLM` in `HKCR` and breaks `.exe` launching).
fn looks_like_unset_default(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with('(')
        && trimmed.ends_with(')')
        && !trimmed.contains('\\')
        && !trimmed.contains('%')
        && !trimmed.contains('"')
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExefileOpenState {
    hklm_key_exists: bool,
    hklm_value: Option<String>,
    hklm_broken: bool,
    hkcu_broken: bool,
    hkcu_value: Option<String>,
}

impl ExefileOpenState {
    fn is_broken(&self) -> bool {
        self.hklm_broken || self.hkcu_broken
    }
}

async fn read_exefile_open_state(runner: &dyn CommandRunner) -> Result<ExefileOpenState, String> {
    let hklm = query_default_value(runner, HKLM_EXEFILE_OPEN_KEY).await?;
    let (hklm_key_exists, hklm_value, hklm_broken) = match hklm {
        None => (false, None, true),
        Some(None) => (true, None, true),
        Some(Some(val)) => {
            let broken = !is_valid_exefile_open_command(&val.data);
            (true, Some(val.data), broken)
        }
    };

    let hkcu = query_default_value(runner, HKCU_EXEFILE_OPEN_KEY).await?;
    let (hkcu_broken, hkcu_value) = match hkcu {
        None | Some(None) => (false, None),
        Some(Some(val)) => {
            if looks_like_unset_default(&val.data) || is_valid_exefile_open_command(&val.data) {
                (false, Some(val.data))
            } else {
                (true, Some(val.data))
            }
        }
    };

    Ok(ExefileOpenState {
        hklm_key_exists,
        hklm_value,
        hklm_broken,
        hkcu_broken,
        hkcu_value,
    })
}

fn exefile_open_issue(config: &ModuleConfig, state: &ExefileOpenState) -> Issue {
    let mut details = Vec::new();
    let mut steps = Vec::new();

    if state.hklm_broken {
        details.push(format!(
            "{HKLM_EXEFILE_OPEN_KEY}\\(Default) = {}",
            state.hklm_value.as_deref().unwrap_or("(missing)")
        ));
        if config.auto_backup_registry && state.hklm_key_exists {
            steps.push(format!(
                "Back up {HKLM_EXEFILE_OPEN_KEY} to the registry backups"
            ));
        }
        steps.push(format!(
            r#"reg add "{HKLM_EXEFILE_OPEN_KEY}" /ve /t REG_SZ /d "\"%1\" %*" /f"#
        ));
    }
    if state.hkcu_broken {
        details.push(format!(
            "{HKCU_EXEFILE_OPEN_KEY}\\(Default) = {}",
            state.hkcu_value.as_deref().unwrap_or("(override)")
        ));
        if config.auto_backup_registry {
            steps.push(format!(
                "Back up {HKCU_EXEFILE_OPEN_KEY} to the registry backups"
            ));
        }
        steps.push(format!(r#"reg delete "{HKCU_EXEFILE_OPEN_KEY}" /f"#));
    }
    steps.push(format!(
        "Read exefile\\shell\\open\\command back and confirm it is {EXEFILE_DEFAULT_CMD}"
    ));

    let mut issue = Issue::new(
        EXEFILE_OPEN_ID,
        "tweaks",
        "Executable (.exe) open command association is broken",
        "Tweaks & Policies",
        Severity::Critical,
        RiskScore::High,
        format!(
            "The exefile\\shell\\open\\command registry handler is missing or does not match Windows' default {EXEFILE_DEFAULT_CMD}. When this handler is corrupted or hijacked, .exe applications fail to launch or launch through an unintended program."
        ),
        details.join("\n"),
        format!("Back up the key and restore exefile\\shell\\open\\command to {EXEFILE_DEFAULT_CMD}"),
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    issue
}

async fn fix_exefile_open(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
) -> Result<String, String> {
    let before = read_exefile_open_state(runner).await?;
    if !before.is_broken() {
        return Ok(format!(
            "exefile\\shell\\open\\command is already set to {EXEFILE_DEFAULT_CMD} - nothing to change."
        ));
    }

    let manager = RegBackupManager::with_dir(backup_dir.to_path_buf());
    if before.hklm_broken {
        if config.auto_backup_registry && before.hklm_key_exists {
            manager
                .export_key_with(
                    runner,
                    HKLM_EXEFILE_OPEN_KEY,
                    "Before restoring HKLM exefile\\shell\\open\\command",
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of '{HKLM_EXEFILE_OPEN_KEY}' failed ({e}). Nothing was changed."
                    )
                })?;
        }
        let out = runner
            .run(
                "reg.exe",
                &[
                    "add",
                    HKLM_EXEFILE_OPEN_KEY,
                    "/ve",
                    "/t",
                    "REG_SZ",
                    "/d",
                    EXEFILE_DEFAULT_CMD,
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not restore {HKLM_EXEFILE_OPEN_KEY} (exit code {:?}): {}",
                out.exit_code,
                [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
            ));
        }
    }

    if before.hkcu_broken {
        if config.auto_backup_registry {
            manager
                .export_key_with(
                    runner,
                    HKCU_EXEFILE_OPEN_KEY,
                    "Before removing broken HKCU exefile\\shell\\open\\command override",
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of '{HKCU_EXEFILE_OPEN_KEY}' failed ({e}). Nothing was changed."
                    )
                })?;
        }
        let out = runner
            .run(
                "reg.exe",
                &["delete", HKCU_EXEFILE_OPEN_KEY, "/f"],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not delete {HKCU_EXEFILE_OPEN_KEY} (exit code {:?}): {}",
                out.exit_code,
                [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
            ));
        }
    }

    let after = read_exefile_open_state(runner).await?;
    if after.is_broken() {
        return Err(format!(
            "exefile\\shell\\open\\command was updated but verification still shows a broken handler (HKLM: {}, HKCU: {}).",
            after.hklm_value.as_deref().unwrap_or("(missing)"),
            after.hkcu_value.as_deref().unwrap_or("(none)")
        ));
    }

    Ok(format!(
        "Restored exefile\\shell\\open\\command to {EXEFILE_DEFAULT_CMD}.{}",
        if config.auto_backup_registry {
            " A registry backup was taken first."
        } else {
            ""
        }
    ))
}

// =============================================================================
// 3. Winlogon\Userinit
// =============================================================================

/// Default `Winlogon\Userinit` value for `windows_root`, e.g.
/// `C:\Windows\system32\userinit.exe,`.
pub fn default_winlogon_userinit(windows_root: &Path) -> String {
    let root = windows_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    format!(r"{root}\system32\userinit.exe,")
}

/// Whether `raw` contains Windows' `userinit.exe` entry so sign-in succeeds.
pub fn is_valid_winlogon_userinit(raw: &str, windows_root: &Path) -> bool {
    let expected_full = format!(
        r"{}\system32\userinit.exe",
        windows_root
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
    );

    raw.split(',').any(|segment| {
        let trimmed = segment.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            return false;
        }
        let expanded = expand_system_root(trimmed, windows_root).replace('/', "\\");
        expanded.eq_ignore_ascii_case("userinit.exe")
            || expanded.eq_ignore_ascii_case("userinit")
            || expanded.eq_ignore_ascii_case(r"system32\userinit.exe")
            || expanded.eq_ignore_ascii_case(&expected_full)
    })
}

fn winlogon_userinit_issue(
    config: &ModuleConfig,
    raw_value: Option<&str>,
    windows_root: &Path,
) -> Issue {
    let default_val = default_winlogon_userinit(windows_root);
    let mut steps = Vec::new();
    if config.auto_backup_registry && raw_value.is_some() {
        steps.push(format!(
            "Back up Userinit of {WINLOGON_KEY} to the registry backups"
        ));
    }
    steps.push(format!(
        r#"reg add "{WINLOGON_KEY}" /v Userinit /t REG_SZ /d "{default_val}" /f"#
    ));
    steps.push("Read Winlogon\\Userinit back and confirm it includes userinit.exe".to_string());
    steps.push("Restart Windows".to_string());

    let shown = match raw_value {
        Some(v) if !v.trim().is_empty() => format!("'{}'", v.trim()),
        Some(_) => "(empty)".to_string(),
        None => "(missing)".to_string(),
    };

    let mut issue = Issue::new(
        WINLOGON_USERINIT_ID,
        "tweaks",
        "Windows logon initializer (Winlogon\\Userinit) is missing userinit.exe",
        "Tweaks & Policies",
        Severity::Critical,
        RiskScore::High,
        format!(
            "Winlogon\\Userinit is {shown} and does not reference userinit.exe. Without userinit.exe, Windows cannot initialize user sessions and signing in immediately logs back out."
        ),
        format!(
            "{WINLOGON_KEY}\\Userinit = {shown}\nExpected default: {default_val}"
        ),
        format!("Back up and restore Winlogon\\Userinit to {default_val}, then restart Windows"),
        steps,
    )
    .with_requires_reboot(true)
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    issue
}

async fn fix_winlogon_userinit(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
) -> Result<String, String> {
    let current = read_string_value(runner, WINLOGON_KEY, "Userinit").await?;
    if let Some(ref val) = current
        && is_valid_winlogon_userinit(&val.data, windows_root)
    {
        return Ok(
            "Winlogon\\Userinit already references userinit.exe - nothing to change.".to_string(),
        );
    }

    if config.auto_backup_registry && current.is_some() {
        RegBackupManager::with_dir(backup_dir.to_path_buf())
            .export_value_with(
                runner,
                WINLOGON_KEY,
                "Userinit",
                "Before restoring Winlogon\\Userinit to userinit.exe",
            )
            .await
            .map_err(|e| {
                format!(
                    "Aborted: the registry backup of {WINLOGON_KEY}\\Userinit failed ({e}). Nothing was changed."
                )
            })?;
    }

    let default_val = default_winlogon_userinit(windows_root);
    let out = runner
        .run(
            "reg.exe",
            &[
                "add",
                WINLOGON_KEY,
                "/v",
                "Userinit",
                "/t",
                "REG_SZ",
                "/d",
                &default_val,
                "/f",
            ],
            Duration::from_secs(10),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "Could not restore {WINLOGON_KEY}\\Userinit (exit code {:?}): {}",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }

    match read_string_value(runner, WINLOGON_KEY, "Userinit").await? {
        Some(after) if is_valid_winlogon_userinit(&after.data, windows_root) => Ok(format!(
            "Restored Winlogon\\Userinit to {default_val}. Restart Windows for the change to take effect.{}",
            if config.auto_backup_registry && current.is_some() {
                " Its old value is in the registry backups."
            } else {
                ""
            }
        )),
        other => Err(format!(
            "{WINLOGON_KEY}\\Userinit was set to '{default_val}' but reads {}.",
            other.map_or("nothing".to_string(), |v| format!("'{}'", v.data))
        )),
    }
}

// =============================================================================
// 4. Dead fixed-drive AppInit_DLLs entries
// =============================================================================

/// Result of classifying every token in an `AppInit_DLLs` value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppInitPartition {
    /// Raw tokens preserved unchanged (existing DLLs, non-fixed/network/removable
    /// drives, UNC shares, relative names, unknown environment variables).
    pub kept_raw: Vec<String>,
    /// `(raw_token, resolved_missing_path)` entries pointing to missing files on
    /// local fixed drives.
    pub dead: Vec<(String, PathBuf)>,
}

/// Split an `AppInit_DLLs` string into individual raw tokens, respecting quotes,
/// commas, whitespace, and single unquoted paths containing spaces.
///
/// Never calls `Path::try_exists()` (`is_gone`) on non-fixed drives so mapped
/// SMB shares or removable drives cannot stall scanning or probe host drives.
fn tokenize_appinit_dlls(
    raw: &str,
    windows_root: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> Vec<String> {
    // First split on commas outside double quotes.
    let mut comma_segments = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                comma_segments.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    comma_segments.push(&raw[start..]);

    let mut tokens = Vec::new();
    for seg in comma_segments {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        // If an unquoted segment contains spaces, check whether it represents
        // a single file path (either a single `.dll` path with no second `.dll`
        // or second drive prefix, or an existing file on a local fixed drive).
        if !trimmed.contains('"') && trimmed.contains(char::is_whitespace) {
            let expanded = expand_system_root(trimmed, windows_root);
            let single_dll_path = {
                let lower = expanded.to_ascii_lowercase();
                let dll_matches: Vec<usize> = lower.match_indices(".dll").map(|(i, _)| i).collect();
                let has_second_drive = expanded.char_indices().skip(2).any(|(i, c)| {
                    c == ':'
                        && i > 0
                        && expanded.as_bytes()[i - 1].is_ascii_alphabetic()
                        && expanded.as_bytes().get(i + 1) == Some(&b'\\')
                        && expanded[..i - 1].ends_with(char::is_whitespace)
                });
                lower.ends_with(".dll") && dll_matches.len() == 1 && !has_second_drive
            };
            let whole_path = Path::new(&expanded);
            if single_dll_path
                || (!expanded.contains('%')
                    && whole_path.is_absolute()
                    && on_fixed_drive(whole_path, drive_type)
                    && !is_gone(whole_path))
            {
                tokens.push(trimmed.to_string());
                continue;
            }
        }

        // Quote-aware whitespace tokenization.
        let mut cur = String::new();
        let mut quoted = false;
        for ch in trimmed.chars() {
            match ch {
                '"' => {
                    quoted = !quoted;
                    cur.push(ch);
                }
                c if c.is_whitespace() && !quoted => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            tokens.push(cur);
        }
    }
    tokens
}

/// Partition an `AppInit_DLLs` registry string into preserved entries and dead
/// fixed-drive entries.
///
/// Only entries resolving to an absolute path on a local fixed drive
/// (`GetDriveTypeW == DRIVE_FIXED`) whose file Windows confirms is gone
/// (`try_exists() == Ok(false)`) are flagged as dead. Network/removable drives,
/// UNC shares, unknown environment variables, bare filenames, and existing DLLs
/// are always preserved.
pub fn partition_appinit_entries(
    raw: &str,
    windows_root: &Path,
    drive_type: &dyn Fn(char) -> u32,
) -> AppInitPartition {
    let mut result = AppInitPartition::default();
    for token in tokenize_appinit_dlls(raw, windows_root, drive_type) {
        let unquoted = token.trim().trim_matches('"').trim();
        if unquoted.is_empty() {
            continue;
        }
        let expanded = expand_system_root(unquoted, windows_root);
        // Unknown environment variables cannot be resolved reliably.
        if expanded.contains('%') {
            result.kept_raw.push(token);
            continue;
        }
        let path = PathBuf::from(&expanded);
        if path.is_absolute() && on_fixed_drive(&path, drive_type) && is_gone(&path) {
            result.dead.push((token, path));
        } else {
            result.kept_raw.push(token);
        }
    }
    result
}

fn appinit_issue(
    config: &ModuleConfig,
    issue_id: &'static str,
    key: &'static str,
    arch_label: &'static str,
    partition: &AppInitPartition,
) -> Issue {
    let dead_paths: Vec<String> = partition
        .dead
        .iter()
        .map(|(_, path)| path.display().to_string())
        .collect();
    let replacement = partition.kept_raw.join(",");

    let mut steps = Vec::new();
    if config.auto_backup_registry {
        steps.push(format!(
            "Back up AppInit_DLLs of {key} to the registry backups"
        ));
    }
    steps.push(format!(
        r#"reg add "{key}" /v AppInit_DLLs /t REG_SZ /d "{replacement}" /f"#
    ));
    steps.push("Read AppInit_DLLs back and confirm dead entries are removed".to_string());
    steps.push("Restart Windows".to_string());

    let mut details = vec![format!(
        "{key}\\AppInit_DLLs\nMissing fixed-drive DLL(s): {}",
        dead_paths.join(", ")
    )];
    if !partition.kept_raw.is_empty() {
        details.push(format!(
            "Preserved entries: {}",
            partition.kept_raw.join(", ")
        ));
    }

    let mut issue = Issue::new(
        issue_id,
        "tweaks",
        format!(
            "Dead AppInit_DLLs entry ({arch_label}) references {} missing DLL(s)",
            partition.dead.len()
        ),
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::High,
        format!(
            "AppInit_DLLs under {arch_label} Windows loads {} DLL(s) into every user-mode process that uses user32.dll, but the file(s) no longer exist on a local fixed drive. Uninstalled hooks or leftover malware leave dead entries behind.",
            partition.dead.len()
        ),
        details.join("\n"),
        "Back up AppInit_DLLs, remove only the missing fixed-drive entries, and restart Windows",
        steps,
    )
    .with_requires_reboot(true)
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::Leftovers);
    issue.is_selected = false;
    issue
}

async fn fix_appinit(
    key: &'static str,
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
) -> Result<String, String> {
    let Some(current) = read_string_value(runner, key, "AppInit_DLLs").await? else {
        return Ok(format!(
            "{key}\\AppInit_DLLs is not set - nothing to change."
        ));
    };
    let partition = partition_appinit_entries(&current.data, windows_root, drive_type);
    if partition.dead.is_empty() {
        return Ok(format!(
            "No dead fixed-drive AppInit_DLLs entries remain under {key} - nothing to change."
        ));
    }

    if config.auto_backup_registry {
        RegBackupManager::with_dir(backup_dir.to_path_buf())
            .export_value_with(
                runner,
                key,
                "AppInit_DLLs",
                &format!("Before removing dead AppInit_DLLs entries from {key}"),
            )
            .await
            .map_err(|e| {
                format!(
                    "Aborted: the registry backup of {key}\\AppInit_DLLs failed ({e}). Nothing was changed."
                )
            })?;
    }

    let replacement = partition.kept_raw.join(",");
    let out = runner
        .run(
            "reg.exe",
            &[
                "add",
                key,
                "/v",
                "AppInit_DLLs",
                "/t",
                "REG_SZ",
                "/d",
                &replacement,
                "/f",
            ],
            Duration::from_secs(10),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "Could not update {key}\\AppInit_DLLs (exit code {:?}): {}",
            out.exit_code,
            [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
        ));
    }

    let after = read_string_value(runner, key, "AppInit_DLLs").await?;
    let after_dead = after
        .as_ref()
        .map(|v| partition_appinit_entries(&v.data, windows_root, drive_type).dead)
        .unwrap_or_default();
    if !after_dead.is_empty() {
        return Err(format!(
            "{key}\\AppInit_DLLs was updated but dead entries are still present: {}",
            after_dead
                .iter()
                .map(|(raw, _)| raw.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    Ok(format!(
        "Removed {} dead AppInit_DLLs entry/entries from {key} (preserved {}). Restart Windows for the change to take effect.{}",
        partition.dead.len(),
        partition.kept_raw.len(),
        if config.auto_backup_registry {
            " A registry backup was taken first."
        } else {
            ""
        }
    ))
}

// =============================================================================
// Combined scan / fix entrypoints
// =============================================================================

/// Scan `.lnk` `UserChoice`, `exefile\shell\open\command`, `Winlogon\Userinit`,
/// and native/WOW64 `AppInit_DLLs`.
pub(crate) async fn scan(
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    windows_root: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut had_error = false;

    // 1. .lnk UserChoice override
    match registry::query(runner, LNK_USERCHOICE_KEY, false).await {
        Ok(keys) => {
            if let Some(prog_id) = broken_lnk_userchoice(keys.as_deref()) {
                issues.push(lnk_userchoice_issue(config, &prog_id));
            }
        }
        Err(_) => had_error = true,
    }

    // 2. exefile\shell\open\command
    match read_exefile_open_state(runner).await {
        Ok(state) if state.is_broken() => {
            issues.push(exefile_open_issue(config, &state));
        }
        Ok(_) => {}
        Err(_) => had_error = true,
    }

    // 3. Winlogon\Userinit
    match read_string_value(runner, WINLOGON_KEY, "Userinit").await {
        Ok(Some(val)) => {
            if !is_valid_winlogon_userinit(&val.data, windows_root) {
                issues.push(winlogon_userinit_issue(
                    config,
                    Some(&val.data),
                    windows_root,
                ));
            }
        }
        Ok(None) => {
            issues.push(winlogon_userinit_issue(config, None, windows_root));
        }
        Err(_) => had_error = true,
    }

    // 4. Dead fixed-drive AppInit_DLLs (native + WOW6432Node)
    for (issue_id, key, label) in [
        (APPINIT_DLLS_ID, APPINIT_KEY, "native"),
        (APPINIT_DLLS_WOW64_ID, APPINIT_WOW64_KEY, "WOW6432Node"),
    ] {
        match read_string_value(runner, key, "AppInit_DLLs").await {
            Ok(Some(val)) if !val.data.trim().is_empty() => {
                let partition = partition_appinit_entries(&val.data, windows_root, drive_type);
                if !partition.dead.is_empty() {
                    issues.push(appinit_issue(config, issue_id, key, label, &partition));
                }
            }
            Ok(_) => {}
            Err(_) => had_error = true,
        }
    }

    if had_error {
        not_checked.push(FILE_ASSOC_LOGON_NOT_CHECKED);
    }
    issues
}

/// Dispatch repair for any issue emitted by [`scan`].
pub(crate) async fn fix(
    issue_id: &str,
    runner: &dyn CommandRunner,
    config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
    drive_type: &(dyn Fn(char) -> u32 + Sync),
) -> Result<String, String> {
    match issue_id {
        LNK_USERCHOICE_ID => fix_lnk_userchoice(runner, config, backup_dir).await,
        EXEFILE_OPEN_ID => fix_exefile_open(runner, config, backup_dir).await,
        WINLOGON_USERINIT_ID => {
            fix_winlogon_userinit(runner, config, backup_dir, windows_root).await
        }
        APPINIT_DLLS_ID => {
            fix_appinit(
                APPINIT_KEY,
                runner,
                config,
                backup_dir,
                windows_root,
                drive_type,
            )
            .await
        }
        APPINIT_DLLS_WOW64_ID => {
            fix_appinit(
                APPINIT_WOW64_KEY,
                runner,
                config,
                backup_dir,
                windows_root,
                drive_type,
            )
            .await
        }
        other => Err(format!("Unknown file_assoc_logon issue id: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::reg_backup::test_support::utf16;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};
    use crate::utils::system_info::DRIVE_FIXED;
    use crate::utils::test_tmp::TempDir;

    /// Real Windows 11 Pro (German, CP850) `reg query` raw pipe bytes.
    const REG_EXEFILE_OPEN_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_exefile_open_command.bin");
    const REG_EXEFILE_UNSET_DE_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_exefile_open_unset_de.bin");
    const REG_WINLOGON_USERINIT_REAL: &[u8] =
        include_bytes!("../../../tests/fixtures/console/reg_query_winlogon_userinit.bin");

    /// Constructed broken `.lnk\UserChoice` sample (healthy host has no `.lnk\UserChoice` override).
    const LNK_USERCHOICE_NOTEPAD_CONSTRUCTED: &str = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.lnk\\UserChoice\r\n    ProgId    REG_SZ    Applications\\notepad.exe\r\n\r\n";
    /// Constructed broken `HKLM\...\exefile\shell\open\command` sample (healthy host is `"%1" %*`).
    const EXEFILE_OPEN_BROKEN_CONSTRUCTED: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Default)    REG_SZ    notepad.exe \"%1\"\r\n\r\n";
    /// Constructed empty-string hijack under `HKCU\...\exefile\shell\open\command` (healthy host has no HKCU override).
    const HKCU_EXEFILE_OPEN_EMPTY_CONSTRUCTED: &str = "\r\nHKEY_CURRENT_USER\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Standard)    REG_SZ    \r\n\r\n";

    fn reg_missing() -> CmdOutput {
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key or value.",
        )
    }

    fn healthy_mock() -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.add_response(LNK_USERCHOICE_KEY, reg_missing());
        mock.add_response(
            HKLM_EXEFILE_OPEN_KEY,
            CmdOutput::ok(decode_output_in(
                REG_EXEFILE_OPEN_REAL,
                CodePage::of("reg.exe"),
            )),
        );
        mock.add_response(HKCU_EXEFILE_OPEN_KEY, reg_missing());
        mock.add_response(
            "/v Userinit",
            CmdOutput::ok(decode_output_in(
                REG_WINLOGON_USERINIT_REAL,
                CodePage::of("reg.exe"),
            )),
        );
        mock.add_response("/v AppInit_DLLs", reg_missing());
        mock
    }

    #[test]
    fn validates_exefile_open_and_winlogon_userinit() {
        assert!(is_valid_exefile_open_command(r#""%1" %*"#));
        assert!(is_valid_exefile_open_command(r#"  "%1"   %*  "#));
        assert!(!is_valid_exefile_open_command(""));
        assert!(!is_valid_exefile_open_command(r#"notepad.exe "%1""#));
        assert!(!is_valid_exefile_open_command(r#"evil.exe "%1" %*"#));
        assert!(!is_valid_exefile_open_command("(Wert nicht festgelegt)"));

        let win = PathBuf::from(r"C:\Windows");
        assert!(is_valid_winlogon_userinit(
            r"C:\Windows\system32\userinit.exe,",
            &win
        ));
        assert!(is_valid_winlogon_userinit(
            r"%SystemRoot%\System32\userinit.exe,C:\Custom\helper.exe",
            &win
        ));
        assert!(is_valid_winlogon_userinit("userinit.exe,", &win));
        assert!(!is_valid_winlogon_userinit("", &win));
        assert!(!is_valid_winlogon_userinit(r"C:\Temp\evil.exe,", &win));
        assert!(!is_valid_winlogon_userinit(
            r"D:\Windows\system32\userinit.exe,",
            &win
        ));
    }

    #[test]
    fn appinit_partition_flags_only_missing_fixed_drive_dlls() {
        let dir = TempDir::new("appinit_partition");
        let existing_dll = dir.path().join("legit.dll");
        std::fs::write(&existing_dll, b"MZ").unwrap();
        let missing_dll = dir.path().join("removed.dll");

        let drives = |letter: char| match letter {
            'Z' => 4, // network
            'E' => 2, // removable
            _ => DRIVE_FIXED,
        };
        let win = PathBuf::from(r"C:\Windows");

        let raw = format!(
            r#""{}", {}, Z:\NetShare\hook.dll, E:\Usb\hook.dll, \\server\share\hook.dll, bare.dll, %CUSTOM%\hook.dll"#,
            existing_dll.display(),
            missing_dll.display()
        );
        let part = partition_appinit_entries(&raw, &win, &drives);
        assert_eq!(part.dead.len(), 1, "{part:?}");
        assert_eq!(part.dead[0].1, missing_dll);
        assert_eq!(part.kept_raw.len(), 6, "{part:?}");
        assert!(part.kept_raw.iter().any(|s| s.contains("legit.dll")));
        assert!(
            part.kept_raw
                .iter()
                .any(|s| s.contains(r"Z:\NetShare\hook.dll"))
        );
        assert!(part.kept_raw.iter().any(|s| s.contains(r"E:\Usb\hook.dll")));
        assert!(
            part.kept_raw
                .iter()
                .any(|s| s.contains(r"\\server\share\hook.dll"))
        );

        // Unquoted network path with spaces must be preserved untouched without
        // probing `Path::try_exists()` on non-fixed drives.
        let unquoted_net = partition_appinit_entries(
            r"Z:\Corp Share\hook.dll, Z:\Corp Share\hook.bin",
            &win,
            &drives,
        );
        assert!(unquoted_net.dead.is_empty(), "{unquoted_net:?}");
        assert!(
            unquoted_net
                .kept_raw
                .iter()
                .any(|s| s == r"Z:\Corp Share\hook.dll"),
            "{unquoted_net:?}"
        );
    }

    #[test]
    fn real_captured_unset_default_de_is_recognized_while_empty_string_is_not() {
        let decoded = decode_output_in(REG_EXEFILE_UNSET_DE_REAL, CodePage::of("reg.exe"));
        let parsed = registry::parse_reg_query(&decoded);
        assert_eq!(parsed.len(), 1);
        let val = parsed[0].values.first().expect("unset default value");
        assert!(
            looks_like_unset_default(&val.data),
            "real German unset default should be recognized: {:?}",
            val.data
        );
        assert!(
            !looks_like_unset_default(""),
            "explicit empty string must NOT be treated as unset"
        );
    }

    #[tokio::test]
    async fn hkcu_empty_string_exefile_hijack_is_flagged_and_deleted_by_fix() {
        let dir = TempDir::new("fix_hkcu_empty_exefile");
        let backup_dir = dir.path().join("backups");
        let mock_hijacked = MockCommandRunner::new();
        mock_hijacked.add_response(LNK_USERCHOICE_KEY, reg_missing());
        mock_hijacked.add_response(
            format!("query {HKLM_EXEFILE_OPEN_KEY} /ve"),
            CmdOutput::ok(decode_output_in(
                REG_EXEFILE_OPEN_REAL,
                CodePage::of("reg.exe"),
            )),
        );
        mock_hijacked.add_response(
            format!("query {HKCU_EXEFILE_OPEN_KEY} /ve"),
            CmdOutput::ok(HKCU_EXEFILE_OPEN_EMPTY_CONSTRUCTED),
        );
        mock_hijacked.add_response_after(
            "reg.exe delete",
            format!("query {HKCU_EXEFILE_OPEN_KEY} /ve"),
            reg_missing(),
        );
        mock_hijacked.add_response(
            "/v Userinit",
            CmdOutput::ok(decode_output_in(
                REG_WINLOGON_USERINIT_REAL,
                CodePage::of("reg.exe"),
            )),
        );
        mock_hijacked.add_response("/v AppInit_DLLs", reg_missing());
        mock_hijacked.add_written_file(
            "reg.exe export",
            2,
            utf16(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_CURRENT_USER\\SOFTWARE\\Classes\\exefile\\shell\\open\\command]\r\n\
                @=\"\"\r\n\r\n",
            ),
        );
        mock_hijacked.add_response("reg.exe export", CmdOutput::ok(""));
        mock_hijacked.add_response("reg.exe delete", CmdOutput::ok(""));

        let win = PathBuf::from(r"C:\Windows");
        let unchecked = Unchecked::default();
        let issues = scan(
            &mock_hijacked,
            &ModuleConfig::default(),
            &win,
            &|_| DRIVE_FIXED,
            &unchecked,
        )
        .await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].id, EXEFILE_OPEN_ID);

        let msg = fix(
            EXEFILE_OPEN_ID,
            &mock_hijacked,
            &ModuleConfig::default(),
            &backup_dir,
            &win,
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap();
        assert!(msg.contains(EXEFILE_DEFAULT_CMD), "{msg}");
        assert!(
            mock_hijacked
                .executed()
                .iter()
                .any(|c| c.contains(&format!("reg.exe delete {HKCU_EXEFILE_OPEN_KEY} /f"))),
            "{:?}",
            mock_hijacked.executed()
        );
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );
    }

    #[tokio::test]
    async fn scan_is_clean_on_healthy_system_including_german_standard_label() {
        let mock = healthy_mock();
        let win = PathBuf::from(r"C:\Windows");
        let unchecked = Unchecked::default();
        let issues = scan(
            &mock,
            &ModuleConfig::default(),
            &win,
            &|_| DRIVE_FIXED,
            &unchecked,
        )
        .await;
        assert!(issues.is_empty(), "{issues:?}");
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_detects_all_four_traps_with_expected_risk_reboot_and_phase() {
        let dir = TempDir::new("file_assoc_scan_all");
        let missing_native = dir.path().join("dead_native.dll");
        let missing_wow64 = dir.path().join("dead_wow64.dll");
        let win = PathBuf::from(r"C:\Windows");

        let mock = MockCommandRunner::new();
        mock.add_response(
            LNK_USERCHOICE_KEY,
            CmdOutput::ok(LNK_USERCHOICE_NOTEPAD_CONSTRUCTED),
        );
        mock.add_response(
            HKLM_EXEFILE_OPEN_KEY,
            CmdOutput::ok(EXEFILE_OPEN_BROKEN_CONSTRUCTED),
        );
        mock.add_response(HKCU_EXEFILE_OPEN_KEY, reg_missing());
        mock.add_response(
            "/v Userinit",
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    \r\n\r\n",
            ),
        );
        mock.add_response(
            format!("{APPINIT_KEY} /v AppInit_DLLs"),
            CmdOutput::ok(format!(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\r\n    AppInit_DLLs    REG_SZ    {}\r\n\r\n",
                missing_native.display()
            )),
        );
        mock.add_response(
            format!("{APPINIT_WOW64_KEY} /v AppInit_DLLs"),
            CmdOutput::ok(format!(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows\r\n    AppInit_DLLs    REG_SZ    {}\r\n\r\n",
                missing_wow64.display()
            )),
        );

        let unchecked = Unchecked::default();
        let issues = scan(
            &mock,
            &ModuleConfig::default(),
            &win,
            &|_| DRIVE_FIXED,
            &unchecked,
        )
        .await;
        assert!(unchecked.notes().is_empty());
        assert_eq!(issues.len(), 5, "{issues:?}");

        for issue in &issues {
            assert_eq!(issue.risk_score, RiskScore::High, "{}", issue.id);
            assert!(!issue.is_selected, "{} must start unticked", issue.id);
            assert_eq!(
                issue.effective_repair_phase(),
                RepairPhase::PoliciesAndServices,
                "{}",
                issue.id
            );
            assert!(handles_issue(&issue.id));
        }

        let by_id = |id: &str| issues.iter().find(|i| i.id == id).unwrap();
        assert!(!by_id(LNK_USERCHOICE_ID).requires_reboot);
        assert!(!by_id(EXEFILE_OPEN_ID).requires_reboot);
        assert!(by_id(WINLOGON_USERINIT_ID).requires_reboot);
        assert!(by_id(APPINIT_DLLS_ID).requires_reboot);
        assert!(by_id(APPINIT_DLLS_WOW64_ID).requires_reboot);
    }

    #[tokio::test]
    async fn scan_records_unchecked_when_registry_access_is_denied() {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "reg.exe",
            CmdOutput::with_output(1, "", "ERROR: Access is denied."),
        );
        let win = PathBuf::from(r"C:\Windows");
        let unchecked = Unchecked::default();
        let issues = scan(
            &mock,
            &ModuleConfig::default(),
            &win,
            &|_| DRIVE_FIXED,
            &unchecked,
        )
        .await;
        assert!(issues.is_empty());
        assert_eq!(unchecked.notes(), vec![FILE_ASSOC_LOGON_NOT_CHECKED]);
    }

    #[tokio::test]
    async fn scan_records_unchecked_without_false_positive_exefile_when_disable_registry_tools_blocks_reg_exe()
     {
        for blocked_stderr in [
            "ERROR: Registry editing has been disabled by your administrator.",
            "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("reg.exe", CmdOutput::with_output(1, "", blocked_stderr));
            let err = read_exefile_open_state(&mock).await.unwrap_err();
            assert!(
                err.contains("failed"),
                "read_exefile_open_state must propagate error for '{blocked_stderr}': {err}"
            );

            let win = PathBuf::from(r"C:\Windows");
            let unchecked = Unchecked::default();
            let issues = scan(
                &mock,
                &ModuleConfig::default(),
                &win,
                &|_| DRIVE_FIXED,
                &unchecked,
            )
            .await;
            assert!(
                issues.is_empty(),
                "must NOT emit false-positive Critical exefile finding for '{blocked_stderr}': {issues:?}"
            );
            assert_eq!(unchecked.notes(), vec![FILE_ASSOC_LOGON_NOT_CHECKED]);
        }
    }

    #[tokio::test]
    async fn fix_lnk_userchoice_backs_up_deletes_and_verifies() {
        let dir = TempDir::new("fix_lnk_ok");
        let backup_dir = dir.path().join("backups");
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("query {LNK_USERCHOICE_KEY}"),
            CmdOutput::ok(
                "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.lnk\\UserChoice\r\n    ProgId    REG_SZ    txtfile\r\n\r\n",
            ),
        );
        mock.add_response_after(
            "reg.exe delete",
            format!("query {LNK_USERCHOICE_KEY}"),
            reg_missing(),
        );
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\.lnk\\UserChoice]\r\n\
                \"ProgId\"=\"txtfile\"\r\n\r\n",
            ),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe delete", CmdOutput::ok(""));

        let msg = fix(
            LNK_USERCHOICE_ID,
            &mock,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap();
        assert!(msg.contains("Removed"), "{msg}");
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );
    }

    #[tokio::test]
    async fn fix_exefile_open_backs_up_restores_and_verifies() {
        let dir = TempDir::new("fix_exefile_ok");
        let backup_dir = dir.path().join("backups");
        let mock = MockCommandRunner::new();
        mock.add_response(
            format!("query {HKLM_EXEFILE_OPEN_KEY} /ve"),
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Default)    REG_SZ    bad.exe \"%1\"\r\n\r\n",
            ),
        );
        mock.add_response_after(
            "reg.exe add",
            format!("query {HKLM_EXEFILE_OPEN_KEY} /ve"),
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command\r\n    (Default)    REG_SZ    \"%1\" %*\r\n\r\n",
            ),
        );
        mock.add_response(format!("query {HKCU_EXEFILE_OPEN_KEY} /ve"), reg_missing());
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\exefile\\shell\\open\\command]\r\n\
                @=\"bad.exe \\\"%1\\\"\"\r\n\r\n",
            ),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let msg = fix(
            EXEFILE_OPEN_ID,
            &mock,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap();
        assert!(msg.contains(EXEFILE_DEFAULT_CMD), "{msg}");
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );
    }

    #[tokio::test]
    async fn fix_winlogon_userinit_backs_up_restores_and_fails_honestly_on_stale_readback() {
        let dir = TempDir::new("fix_userinit");
        let backup_dir = dir.path().join("backups");
        let win = PathBuf::from(r"C:\Windows");

        // Happy path with backup + read-back.
        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v Userinit",
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Bad\\hijack.exe,\r\n\r\n",
            ),
        );
        mock.add_response_after(
            "reg.exe add",
            "/v Userinit",
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Windows\\system32\\userinit.exe,\r\n\r\n",
            ),
        );
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\r\n\
                \"Userinit\"=\"C:\\\\Bad\\\\hijack.exe,\"\r\n\r\n",
            ),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let msg = fix(
            WINLOGON_USERINIT_ID,
            &mock,
            &ModuleConfig::default(),
            &backup_dir,
            &win,
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap();
        assert!(msg.contains("userinit.exe,"), "{msg}");
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );

        // Stale read-back must fail honestly.
        let mock_stale = MockCommandRunner::new();
        mock_stale.add_response(
            "/v Userinit",
            CmdOutput::ok(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n    Userinit    REG_SZ    C:\\Bad\\hijack.exe,\r\n\r\n",
            ),
        );
        mock_stale.add_response("reg.exe add", CmdOutput::ok(""));
        let err = fix(
            WINLOGON_USERINIT_ID,
            &mock_stale,
            &ModuleConfig {
                auto_backup_registry: false,
                ..ModuleConfig::default()
            },
            dir.path(),
            &win,
            &|_| DRIVE_FIXED,
        )
        .await
        .unwrap_err();
        assert!(err.contains("reads 'C:\\Bad\\hijack.exe,'"), "{err}");
    }

    #[tokio::test]
    async fn fix_appinit_preserves_valid_and_network_entries_while_removing_dead_dll() {
        let dir = TempDir::new("fix_appinit");
        let backup_dir = dir.path().join("backups");
        let good_dll = dir.path().join("good.dll");
        std::fs::write(&good_dll, b"MZ").unwrap();
        let dead_dll = dir.path().join("dead.dll");
        let win = PathBuf::from(r"C:\Windows");

        let drives = |letter: char| match letter {
            'Z' => 4,
            _ => DRIVE_FIXED,
        };
        let before_val = format!(
            "{},{},Z:\\Net\\keep.dll",
            good_dll.display(),
            dead_dll.display()
        );
        let after_val = format!("{},Z:\\Net\\keep.dll", good_dll.display());

        let mock = MockCommandRunner::new();
        mock.add_response(
            "/v AppInit_DLLs",
            CmdOutput::ok(format!(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\r\n    AppInit_DLLs    REG_SZ    {before_val}\r\n\r\n"
            )),
        );
        mock.add_response_after(
            "reg.exe add",
            "/v AppInit_DLLs",
            CmdOutput::ok(format!(
                "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\r\n    AppInit_DLLs    REG_SZ    {after_val}\r\n\r\n"
            )),
        );
        let escaped_before = before_val.replace('\\', r"\\");
        mock.add_written_file(
            "reg.exe export",
            2,
            utf16(&format!(
                "Windows Registry Editor Version 5.00\r\n\r\n\
                [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows]\r\n\
                \"AppInit_DLLs\"=\"{escaped_before}\"\r\n\r\n"
            )),
        );
        mock.add_response("reg.exe export", CmdOutput::ok(""));
        mock.add_response("reg.exe add", CmdOutput::ok(""));

        let msg = fix(
            APPINIT_DLLS_ID,
            &mock,
            &ModuleConfig::default(),
            &backup_dir,
            &win,
            &drives,
        )
        .await
        .unwrap();
        assert!(msg.contains("Removed 1 dead"), "{msg}");
        assert!(msg.contains("preserved 2"), "{msg}");
        let add_cmd = mock
            .executed()
            .into_iter()
            .find(|c| c.contains("reg.exe add"))
            .unwrap();
        assert!(add_cmd.contains(&after_val), "{add_cmd}");
        assert!(!add_cmd.contains("dead.dll"), "{add_cmd}");
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );
    }
}
