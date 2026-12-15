//! Registering WinMedic with Windows: the WinMedicHelper scheduled task, and
//! removing the "Start with Windows" Run entry older versions wrote.

use crate::config::AppConfig;
use std::path::Path;

pub const HELPER_TASK_NAME: &str = "WinMedicHelper";
/// The Run value older versions wrote for "Start with Windows".
pub const LEGACY_AUTOSTART_NAME: &str = "WinMedic";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The helper task's name for the signed-in account.
///
/// Tasks in the root folder are machine-wide while settings are per user, so
/// one shared name let two accounts overwrite and delete each other's task.
/// Derived from the process token's SID rather than mutable environment
/// variables (`USERDOMAIN`/`USERNAME`) so accounts cannot collide on hyphens
/// or spoof another user's task name.
pub fn helper_task_name() -> String {
    #[cfg(windows)]
    if let Some(sid) = crate::utils::admin::current_user_sid() {
        return helper_task_name_for_sid(&sid);
    }
    legacy_helper_task_name().unwrap_or_else(|| HELPER_TASK_NAME.to_string())
}

fn helper_task_name_for_sid(sid: &str) -> String {
    let clean: String = sid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{HELPER_TASK_NAME}-{clean}")
}

/// Whether `text` has the syntax of a Windows SID (`S-<rev>-<auth>[-<subauth>...]`).
fn looks_like_sid(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-").or_else(|| text.strip_prefix("s-")) else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(revision) = parts.next() else {
        return false;
    };
    let mut count = 0usize;
    if revision.is_empty() || !revision.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 1
}

/// Build the older env-based task name (`WinMedicHelper-DOMAIN-USER`), kept
/// only for cleaning up pre-existing tasks registered by older releases.
///
/// Returns `None` when either variable is empty or when the combined suffix
/// looks like a Windows SID (`S-1-...`), preventing manipulated `USERDOMAIN` /
/// `USERNAME` env vars from colliding with another user's SID-named task.
fn legacy_helper_task_name_for(domain: &str, user: &str) -> Option<String> {
    if domain.trim().is_empty() || user.trim().is_empty() {
        return None;
    }
    let account: String = format!("{domain}-{user}")
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if looks_like_sid(&account) {
        return None;
    }
    Some(format!("{HELPER_TASK_NAME}-{account}"))
}

fn legacy_helper_task_name() -> Option<String> {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    legacy_helper_task_name_for(&domain, &user)
}

/// The `/SC` schedule and `/MO` modifier for a helper frequency, if schtasks
/// has one.
///
/// `HOURLY` accepts 1-23 and `DAILY` whole days, so an interval such as 30 h
/// has no spelling at all.
pub fn helper_schedule(frequency_hours: u32) -> Option<(&'static str, u32)> {
    match frequency_hours {
        1..=23 => Some(("hourly", frequency_hours)),
        hours if hours % 24 == 0 && (24..=8760).contains(&hours) => Some(("daily", hours / 24)),
        _ => None,
    }
}

/// The command line the task runs.
///
/// WinMedic is a console-subsystem binary, so started directly the task would
/// open a console window on the user's desktop on every run. `conhost
/// --headless` hosts that console without one.
///
/// `conhost` is its full path. schtasks stores the command as it is given,
/// and Task Scheduler expands a `%SystemRoot%` in it only when the task
/// starts: with a `SystemRoot` of the user's in that environment, a program
/// of the user would decide which conhost.exe starts with the highest
/// rights, without a prompt.
#[cfg(windows)]
fn helper_command(conhost: &Path, exe: &Path) -> String {
    format!(
        r#"{} --headless "{}" --helper"#,
        conhost.display(),
        exe.display()
    )
}

/// conhost.exe by its full path, from the system folder Windows reports.
#[cfg(windows)]
fn conhost() -> Result<std::path::PathBuf, String> {
    let path = crate::utils::cmd::system_program("conhost.exe")?;
    // schtasks cuts a command that is not quoted at the first blank, and one
    // that is quoted keeps its quotes in the task.
    if path.to_string_lossy().contains(char::is_whitespace) {
        return Err(format!(
            "The scheduled task was not created: the path of conhost.exe has a blank in it ({})",
            path.display()
        ));
    }
    Ok(path)
}

#[cfg(windows)]
fn current_exe() -> Result<std::path::PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("Failed to determine executable path: {e}"))
}

#[cfg(windows)]
fn schtasks(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;

    std::process::Command::new(crate::utils::cmd::system_program("schtasks.exe")?)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to execute schtasks: {e}"))
}

#[cfg(windows)]
fn check(output: std::process::Output, what: &str) -> Result<(), String> {
    if output.status.success() {
        Ok(())
    } else {
        let err = crate::utils::decode::decode_output(&output.stderr);
        Err(format!("{what}: {}", err.trim()))
    }
}

/// The registered task's XML definition, or `None` when there is no task.
#[cfg(windows)]
fn query_helper_task(name: &str) -> Option<String> {
    let output = schtasks(&["/query", "/tn", name, "/xml"]).ok()?;
    output
        .status
        .success()
        .then(|| crate::utils::decode::decode_output(&output.stdout))
}

/// What keeps WinMedic from letting the helper task start `exe`, if anything.
///
/// The task starts WinMedic with the highest rights, on a schedule and without
/// a UAC prompt. Whoever can change winmedic.exe, or a folder on its path,
/// decides what runs there as Administrator: the signed-in account itself
/// when it sits in Downloads or in WinGet's per-user package folder, and any
/// program that account runs. So the task is only registered for a file that
/// only administrators can change, as under Program Files.
pub fn helper_location_problem(exe: &Path) -> Option<String> {
    crate::utils::acl::admin_only_problem(exe).map(|problem| location_advice(&problem))
}

/// What to do about `problem`, the reason the task may not start the file.
///
/// It said "Move winmedic.exe to ... C:\Program Files\WinMedic". Dragged
/// there from Downloads, on the same drive, the file is moved, and a moved
/// file keeps its owner and its permissions: the check failed again and the
/// message told the user to move the file to the folder it was in. A copy
/// is a new file, which takes its permissions from the folder.
fn location_advice(problem: &str) -> String {
    format!(
        "{problem}, and the scheduled task would start winmedic.exe from there with the highest rights, without asking. \
         Copy winmedic.exe (copy, not move: a moved file keeps its owner) to a folder only administrators can change, \
         such as C:\\Program Files\\WinMedic, and start it from there, \
         or install it with winget install SecretLUL.WinMedic --scope machine, then turn the background scan on again."
    )
}

/// Resolve `exe` to its canonical target after verifying both the caller path
/// (allowing an admin-owned WinGet `--scope machine` link in `Program Files`)
/// and the canonical target are changeable by administrators only.
fn resolve_verified_helper_exe(exe: &Path) -> Result<std::path::PathBuf, String> {
    resolve_verified_helper_exe_with(exe, helper_location_problem)
}

fn resolve_verified_helper_exe_with(
    exe: &Path,
    location_problem: impl Fn(&Path) -> Option<String>,
) -> Result<std::path::PathBuf, String> {
    let canonical = std::fs::canonicalize(exe)
        .map(|resolved| crate::utils::acl::plain(&resolved))
        .map_err(|e| location_advice(&format!("{} could not be resolved ({e})", exe.display())))?;
    if let Some(problem) = location_problem(exe) {
        return Err(problem);
    }
    if let Some(problem) = location_problem(&canonical) {
        return Err(problem);
    }
    Ok(canonical)
}

/// Create or replace the helper task so that it runs the canonicalized `exe`.
#[cfg(windows)]
fn register_helper_task(exe: &Path, frequency_hours: u32) -> Result<(), String> {
    let canonical = resolve_verified_helper_exe(exe)?;
    let (schedule, modifier) = helper_schedule(frequency_hours).ok_or_else(|| {
        format!(
            "Task Scheduler cannot repeat every {frequency_hours} h: use 1-23 hours or whole days"
        )
    })?;
    let name = helper_task_name();
    let output = schtasks(&[
        "/create",
        "/tn",
        &name,
        "/tr",
        &helper_command(&conhost()?, &canonical),
        "/sc",
        schedule,
        "/mo",
        &modifier.to_string(),
        // Without `/rl` a task runs with limited rights, and Windows refuses
        // to start WinMedic, whose manifest demands Administrator rights.
        "/rl",
        "highest",
        "/f",
    ])?;
    check(output, "Could not create the scheduled task")?;
    if let Some(legacy) = legacy_helper_task_name()
        && legacy != name
        && query_helper_task(&legacy).is_some_and(|xml| task_owned_by_current_user(&xml))
    {
        let _ = schtasks(&["/delete", "/tn", &legacy, "/f"]);
    }
    Ok(())
}

/// Delete the helper task, if there is one owned by the current user
/// (including any legacy env-named task whose `<UserId>` matches the current
/// token SID).
#[cfg(windows)]
fn delete_helper_task() -> Result<(), String> {
    let name = helper_task_name();
    if query_helper_task(&name).is_some_and(|xml| task_owned_by_current_user(&xml)) {
        // Only a task that exists and belongs to this account is deleted, so a
        // failure here is a real one (access denied, say) rather than "there
        // was nothing to delete".
        check(
            schtasks(&["/delete", "/tn", &name, "/f"])?,
            "Could not delete the scheduled task",
        )?;
    }
    if let Some(legacy) = legacy_helper_task_name()
        && legacy != name
        && query_helper_task(&legacy).is_some_and(|xml| task_owned_by_current_user(&xml))
    {
        check(
            schtasks(&["/delete", "/tn", &legacy, "/f"])?,
            "Could not delete the scheduled task",
        )?;
    }
    Ok(())
}

/// End the background scan the task is running right now, if it is one owned
/// by the current user.
///
/// It runs from the same winmedic.exe, which cannot be deleted while it
/// does: for [`crate::utils::self_remove`]. Best effort, since a task that
/// is idle has nothing to end.
pub fn end_running_helper() {
    #[cfg(windows)]
    {
        let name = helper_task_name();
        if query_helper_task(&name).is_some_and(|xml| task_owned_by_current_user(&xml)) {
            let _ = schtasks(&["/end", "/tn", &name]);
        }
        if let Some(legacy) = legacy_helper_task_name()
            && legacy != name
            && query_helper_task(&legacy).is_some_and(|xml| task_owned_by_current_user(&xml))
        {
            let _ = schtasks(&["/end", "/tn", &legacy]);
        }
    }
}

pub fn sync_helper_task(enabled: bool, frequency_hours: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        if enabled {
            register_helper_task(&current_exe()?, frequency_hours)
        } else {
            delete_helper_task()
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (enabled, frequency_hours);
        Ok(())
    }
}

/// Whether the helper task exists and runs `exe`.
#[cfg(windows)]
fn helper_task_is_current(exe: &Path) -> bool {
    let Ok(conhost) = conhost() else {
        return false;
    };
    let canonical = std::fs::canonicalize(exe)
        .map(|resolved| crate::utils::acl::plain(&resolved))
        .unwrap_or_else(|_| exe.to_path_buf());
    query_helper_task(&helper_task_name()).is_some_and(|xml| task_runs(&xml, &conhost, &canonical))
}

/// Extract the `<UserId>` inside `<Principals>...</Principals>` from a
/// scheduled task's XML definition.
fn principal_user_id(xml: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = "<principals>";
    let close = "</principals>";
    let start = lower.find(open)? + open.len();
    let end = lower[start..].find(close)? + start;
    let principals = &xml[start..end];
    let uid = xml_tag_value(principals, "UserId")?;
    (!uid.is_empty()).then_some(uid)
}

/// Whether the task XML's `<Principals>/<UserId>` belongs to `current_sid`
/// (or to `current_account` in `DOMAIN\User` form when `<UserId>` is not a
/// SID). Never matches a task owned by a different SID or missing `<UserId>`.
fn task_owned_by_user(xml: &str, current_sid: &str, current_account: Option<&str>) -> bool {
    let Some(user_id) = principal_user_id(xml) else {
        return false;
    };
    if user_id.eq_ignore_ascii_case(current_sid) {
        return true;
    }
    if looks_like_sid(&user_id) {
        return false;
    }
    current_account.is_some_and(|account| user_id.eq_ignore_ascii_case(account))
}

/// Resolve the current process token's `DOMAIN\User` account name directly
/// from Windows (never from mutable environment variables).
#[cfg(windows)]
fn current_user_account_from_token() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, core::ptr::null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == FALSE {
            return None;
        }
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut kind: SID_NAME_USE = 0;
        if LookupAccountSidW(
            core::ptr::null(),
            user.User.Sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ) == FALSE
        {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
        if name.is_empty() {
            return None;
        }
        if domain.is_empty() {
            Some(name)
        } else {
            Some(format!(r"{domain}\{name}"))
        }
    }
}

/// Whether `xml` describes a task owned by the signed-in token user. Fails
/// closed if the token SID cannot be read.
#[cfg(windows)]
fn task_owned_by_current_user(xml: &str) -> bool {
    let Some(sid) = crate::utils::admin::current_user_sid() else {
        return false;
    };
    let account = current_user_account_from_token();
    task_owned_by_user(xml, &sid, account.as_deref())
}

/// Extract the trimmed inner text of `<tag>...</tag>` from XML, matching the
/// tag names case-insensitively and unescaping XML entities in the body.
fn xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let start = lower.find(&open)? + open.len();
    let end = lower[start..].find(&close)? + start;
    Some(crate::utils::event_xml::unescape(xml[start..end].trim()))
}

/// Whether one path component from `schtasks /query /xml` matches `expected`.
///
/// Pure-ASCII components must match verbatim (case-insensitively). For a
/// component containing non-ASCII characters (which `schtasks` may replace
/// with `?` in the console code page), the length and every ASCII character
/// must still match, and any preserved non-ASCII character must match too.
fn component_matches_oem(actual: &str, expected: &str) -> bool {
    if expected.is_ascii() {
        return actual.eq_ignore_ascii_case(expected);
    }
    let actual_chars: Vec<char> = actual.chars().collect();
    let expected_chars: Vec<char> = expected.chars().collect();
    if actual_chars.len() != expected_chars.len() {
        return false;
    }
    actual_chars.into_iter().zip(expected_chars).all(|(a, e)| {
        if e.is_ascii() {
            a.eq_ignore_ascii_case(&e)
        } else {
            a == '?' || a == '\u{FFFD}' || a.to_lowercase().eq(e.to_lowercase())
        }
    })
}

/// Whether the task `xml` describes, as `schtasks /query /xml` prints it,
/// starts `exe` through `conhost` with the highest rights.
fn task_runs(xml: &str, conhost: &Path, exe: &Path) -> bool {
    // A task an older WinMedic registered with limited rights cannot start
    // this one, so it is registered again with the highest.
    let Some(run_level) = xml_tag_value(xml, "RunLevel") else {
        return false;
    };
    if !run_level.eq_ignore_ascii_case("HighestAvailable") {
        return false;
    }
    // WinMedic up to 0.12.0 registered `%SystemRoot%\System32\conhost.exe`,
    // which is expanded when the task starts. Such a task is registered
    // again, with the full path.
    let Some(command) = xml_tag_value(xml, "Command") else {
        return false;
    };
    let expected_conhost = conhost.display().to_string();
    if !command.eq_ignore_ascii_case(&expected_conhost) {
        return false;
    }
    // Match the exact `<Arguments>` element (`--headless "<exe>" --helper`)
    // after XML unescaping so substring matches (`winmedic.exe.old`), altered
    // flags, or directory relocations are never mistaken for current.
    let Some(arguments) = xml_tag_value(xml, "Arguments") else {
        return false;
    };
    let Some(inner) = arguments
        .strip_prefix("--headless \"")
        .and_then(|rest| rest.strip_suffix("\" --helper"))
    else {
        return false;
    };
    let expected_exe = exe.display().to_string();
    if expected_exe.is_ascii() {
        return inner.eq_ignore_ascii_case(&expected_exe);
    }
    let actual_parts: Vec<&str> = inner.split('\\').collect();
    let expected_parts: Vec<&str> = expected_exe.split('\\').collect();
    actual_parts.len() == expected_parts.len()
        && actual_parts
            .into_iter()
            .zip(expected_parts)
            .all(|(actual, expected)| component_matches_oem(actual, expected))
}

/// Whether a Run value is the "Start with Windows" entry an older WinMedic
/// wrote: `"<path to winmedic>" --autostart`.
fn is_legacy_autostart(command: &str) -> bool {
    command.trim_end().ends_with("--autostart")
}

/// Delete the Run entry older versions wrote for "Start with Windows", and
/// say whether there was one.
///
/// Windows does not start a program that demands Administrator rights from a
/// Run entry, so the entry could only fail at every sign-in. A value of the
/// same name that does not start WinMedic is somebody else's and stays.
pub fn remove_legacy_autostart() -> Result<bool, String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};

        let Ok(key) =
            RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE)
        else {
            return Ok(false);
        };
        let ours = key
            .get_value::<String, _>(LEGACY_AUTOSTART_NAME)
            .is_ok_and(|command| is_legacy_autostart(&command));
        if !ours {
            return Ok(false);
        }
        key.delete_value(LEGACY_AUTOSTART_NAME)
            .map(|()| true)
            .map_err(|e| format!("Failed to remove the old \"Start with Windows\" entry: {e}"))
    }

    #[cfg(not(windows))]
    Ok(false)
}

/// Point the task at `exe` when its setting is on, and remove the Run entry
/// older versions wrote for "Start with Windows".
///
/// Run when the window opens, for the running executable, and right after an
/// update that renamed the file, for the new one. The task remembers the
/// executable that was running when the setting last changed, and a
/// hand-downloaded release carries the version in its file name.
///
/// The task is only repaired, never removed: with a corrupt config every
/// setting reads as off, and that must not delete what the user set up. A task
/// left behind is inert anyway, because `--helper` checks the setting. The one
/// exception is a task for a winmedic.exe that someone besides the
/// administrators can change, which an older version registered: it would
/// start whatever is put in its place with the highest rights.
pub fn reconcile(config: &AppConfig, exe: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut problems = Vec::new();
        if config.helper_enabled {
            if let Some(problem) = helper_location_problem(exe) {
                match delete_helper_task() {
                    Ok(()) => problems.push(format!("The background scan is off: {problem}")),
                    Err(e) => problems.push(format!(
                        "{e}. Delete the task {} in Task Scheduler: {problem}",
                        helper_task_name()
                    )),
                }
            } else if !helper_task_is_current(exe) {
                problems.extend(register_helper_task(exe, config.helper_frequency_hours).err());
            }
        }
        problems.extend(remove_legacy_autostart().err());
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (config, exe);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Following "move it to Program Files" led to the same refusal: a file
    /// moved within a drive keeps its owner.
    #[test]
    fn the_advice_for_a_file_its_user_owns_is_to_copy_it() {
        let advice = location_advice(r"PC\Ammar can change C:\Program Files\WinMedic\winmedic.exe");
        assert!(advice.starts_with(r"PC\Ammar can change"), "{advice}");
        assert!(
            advice.contains("Copy winmedic.exe (copy, not move"),
            "{advice}"
        );
        assert!(!advice.contains("Move winmedic.exe"), "{advice}");
        assert!(advice.contains("--scope machine"), "{advice}");
    }

    #[test]
    fn only_intervals_schtasks_can_express_are_scheduled() {
        assert_eq!(helper_schedule(1), Some(("hourly", 1)));
        assert_eq!(helper_schedule(23), Some(("hourly", 23)));
        assert_eq!(helper_schedule(24), Some(("daily", 1)));
        assert_eq!(helper_schedule(48), Some(("daily", 2)));
        assert_eq!(helper_schedule(720), Some(("daily", 30)));
        assert_eq!(helper_schedule(0), None);
        assert_eq!(helper_schedule(30), None, "HOURLY stops at 23");
    }

    #[test]
    fn the_task_name_is_per_account_and_valid() {
        let name = helper_task_name();
        assert!(name.starts_with(HELPER_TASK_NAME));
        assert!(!name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']));
        #[cfg(windows)]
        {
            let sid = crate::utils::admin::current_user_sid().expect("current user SID");
            assert_eq!(name, format!("{HELPER_TASK_NAME}-{sid}"));
        }
    }

    #[test]
    fn distinct_sids_never_collide_in_task_name() {
        assert_ne!(
            helper_task_name_for_sid("S-1-5-21-1-2-3-1001"),
            helper_task_name_for_sid("S-1-5-21-1-2-3-1002")
        );
    }

    /// The task as captured, registered without `/rl highest` and so without
    /// a run level; WinMedic's own carries the one added here.
    fn captured_task(capture: &[u8]) -> String {
        let xml = crate::utils::decode::decode_output(capture);
        assert!(!xml.contains("RunLevel"), "captured with limited rights");
        xml.replace(
            "</LogonType>",
            "</LogonType><RunLevel>HighestAvailable</RunLevel>",
        )
    }

    /// What `schtasks /query /xml` prints for the task WinMedic registers.
    const TASK: &[u8] =
        include_bytes!("../../tests/fixtures/console/schtasks_query_xml_helper.bin");
    /// The same for the task WinMedic up to 0.12.0 registered.
    const TASK_WITH_SYSTEMROOT: &[u8] =
        include_bytes!("../../tests/fixtures/console/schtasks_query_xml_helper_systemroot.bin");
    const CONHOST: &str = r"C:\WINDOWS\system32\conhost.exe";
    const EXE: &str = r"C:\Program Files\Tom & Jerry\winmedic.exe";

    #[cfg(windows)]
    #[test]
    fn the_task_starts_conhost_by_its_full_path() {
        // The command line the capture was registered with.
        assert_eq!(
            helper_command(Path::new(CONHOST), Path::new(EXE)),
            r#"C:\WINDOWS\system32\conhost.exe --headless "C:\Program Files\Tom & Jerry\winmedic.exe" --helper"#
        );
        let conhost = conhost().expect("Windows names its system folder");
        assert!(conhost.is_absolute());
        assert!(conhost.is_file(), "no {}", conhost.display());
    }

    #[test]
    fn a_path_with_an_ampersand_is_found_in_the_task() {
        let xml = captured_task(TASK);
        assert!(xml.contains("Tom &amp; Jerry"));
        assert!(task_runs(&xml, Path::new(CONHOST), Path::new(EXE)));
        // Windows spells its folder in more than one letter case.
        assert!(task_runs(
            &xml,
            Path::new(r"C:\Windows\System32\conhost.exe"),
            Path::new(EXE)
        ));
        assert!(!task_runs(
            &xml,
            Path::new(CONHOST),
            Path::new(r"C:\Program Files\WinMedic\winmedic.exe")
        ));
        // As captured: limited rights.
        let limited = crate::utils::decode::decode_output(TASK);
        assert!(!task_runs(&limited, Path::new(CONHOST), Path::new(EXE)));
    }

    /// The folder of a path outside ASCII cannot be found in what schtasks
    /// prints; the file's name can.
    #[test]
    fn a_task_in_a_folder_outside_ascii_is_still_told_by_its_file_name() {
        // What schtasks makes of "Büro" depends on the console code page.
        let xml = captured_task(TASK).replace(
            r"C:\Program Files\Tom &amp; Jerry\winmedic.exe",
            r"C:\Program Files\B?ro\winmedic-v0.12.0.exe",
        );
        assert!(xml.contains("winmedic-v0.12.0.exe"), "{xml}");
        let at = |name: &str| format!("C:\\Program Files\\B\u{fc}ro\\{name}");
        assert!(task_runs(
            &xml,
            Path::new(CONHOST),
            Path::new(&at("winmedic-v0.12.0.exe"))
        ));
        // After the update renamed the file, the task starts the old name.
        assert!(!task_runs(
            &xml,
            Path::new(CONHOST),
            Path::new(&at("winmedic-v0.13.0.exe"))
        ));
        // Relocating to a different non-ASCII directory must not match.
        assert!(!task_runs(
            &xml,
            Path::new(CONHOST),
            Path::new("C:\\Program Files\\\u{c4}nderung\\winmedic-v0.12.0.exe")
        ));
        // Relocating to a different ASCII parent directory must not match.
        assert!(!task_runs(
            &xml,
            Path::new(CONHOST),
            Path::new("C:\\Other\\B\u{fc}ro\\winmedic-v0.12.0.exe")
        ));
    }

    #[test]
    fn task_runs_rejects_substring_and_wrong_flag_matches() {
        let xml = captured_task(TASK);
        // Substring of `winmedic.exe.old` must not match `winmedic.exe`.
        let old_exe_xml = xml.replace("winmedic.exe", "winmedic.exe.old");
        assert!(!task_runs(&old_exe_xml, Path::new(CONHOST), Path::new(EXE)));

        // Wrong flag (`--scan` instead of `--helper`) must not match.
        let wrong_flag_xml = xml.replace("--helper", "--scan");
        assert!(!task_runs(
            &wrong_flag_xml,
            Path::new(CONHOST),
            Path::new(EXE)
        ));

        // Missing `--headless` wrapper must not match.
        let no_headless_xml = xml.replace("--headless ", "");
        assert!(!task_runs(
            &no_headless_xml,
            Path::new(CONHOST),
            Path::new(EXE)
        ));
    }

    /// A task whose command Task Scheduler expands from `%SystemRoot%` when
    /// it starts is not current, so it is registered again.
    #[test]
    fn a_task_that_starts_conhost_through_systemroot_is_not_current() {
        let xml = captured_task(TASK_WITH_SYSTEMROOT);
        assert!(xml.contains(r"<Command>%SystemRoot%\System32\conhost.exe</Command>"));
        assert!(!task_runs(&xml, Path::new(CONHOST), Path::new(EXE)));
    }

    /// What 0.5.0 to 0.6.0 wrote is removed; another program's value under
    /// the same name is not.
    #[test]
    fn only_the_entry_winmedic_wrote_is_removed() {
        assert!(is_legacy_autostart(
            r#""C:\Tools\winmedic.exe" --autostart"#
        ));
        assert!(is_legacy_autostart(
            r#""C:\Users\Some User\AppData\Local\Microsoft\WinGet\Links\winmedic.exe" --autostart"#
        ));
        assert!(!is_legacy_autostart(r#""C:\Tools\winmedic.exe""#));
        assert!(!is_legacy_autostart(
            r#""C:\Program Files\Other\app.exe" /min"#
        ));
    }

    #[test]
    fn legacy_task_name_cannot_collide_with_sid_named_tasks() {
        // Manipulated env vars attempting to forge another user's SID task name.
        assert_eq!(
            legacy_helper_task_name_for("S-1-5-21-1111111111-2222222222-3333333333", "1002"),
            None
        );
        assert_eq!(legacy_helper_task_name_for("s-1-5", "18"), None);
        assert_eq!(legacy_helper_task_name_for("", "alice"), None);
        assert_eq!(legacy_helper_task_name_for("CORP", ""), None);

        // Normal domain + username still yields the legacy cleanup name.
        assert_eq!(
            legacy_helper_task_name_for("CORP", "alice").as_deref(),
            Some("WinMedicHelper-CORP-alice")
        );
    }

    #[test]
    fn task_ownership_requires_matching_principal_sid_or_token_account() {
        let xml = captured_task(TASK);
        let owner_sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let other_sid = "S-1-5-21-1111111111-2222222222-3333333333-1002";

        // Matching SID passes.
        assert!(task_owned_by_user(&xml, owner_sid, Some(r"PC\User")));
        // Different user's SID (e.g. hyphen-colliding CORP-EU\alice vs CORP\eu-alice) is rejected.
        assert!(!task_owned_by_user(&xml, other_sid, Some(r"PC\User")));

        // A task whose <UserId> is a legacy DOMAIN\User string matches only the
        // token-derived account, never a different account or missing account.
        let named_xml = xml.replace(owner_sid, r"CORP-EU\alice");
        assert!(task_owned_by_user(
            &named_xml,
            owner_sid,
            Some(r"CORP-EU\alice")
        ));
        assert!(!task_owned_by_user(
            &named_xml,
            other_sid,
            Some(r"CORP\eu-alice")
        ));
        assert!(!task_owned_by_user(&named_xml, owner_sid, None));

        // Missing <UserId> fails closed, even if another element mentions the SID.
        let no_uid = xml
            .replace(&format!("<UserId>{owner_sid}</UserId>"), "")
            .replace(
                "<Author>PC\\User</Author>",
                &format!("<Author><UserId>{owner_sid}</UserId></Author>"),
            );
        assert!(!task_owned_by_user(&no_uid, owner_sid, Some(r"PC\User")));
    }

    #[cfg(windows)]
    #[test]
    fn resolve_verified_helper_exe_resolves_trusted_link_and_rejects_untrusted() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let base = std::env::temp_dir().join(format!(
            "winmedic_bg_link_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pkg_dir = base.join(r"WinGet\Packages\SecretLUL.WinMedic_test");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let pkg_exe = pkg_dir.join("winmedic.exe");
        std::fs::write(&pkg_exe, b"MZ").unwrap();

        let link_dir = base.join(r"WinGet\Links");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link_dir)
            .arg(&pkg_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());

        let via_link = link_dir.join("winmedic.exe");
        // Production check rejects user-writable temp link/binary.
        let err = resolve_verified_helper_exe(&via_link).unwrap_err();
        assert!(err.contains("Copy winmedic.exe"), "{err}");

        // When both link and canonical target pass the admin-only ACL check
        // (as under `C:\Program Files\WinGet\Links` -> `Packages`), resolves
        // to the canonical package binary.
        let resolved = resolve_verified_helper_exe_with(&via_link, |_| None)
            .expect("trusted link and target must resolve");
        assert_eq!(
            resolved.to_string_lossy().to_ascii_lowercase(),
            crate::utils::acl::plain(&std::fs::canonicalize(&pkg_exe).unwrap())
                .to_string_lossy()
                .to_ascii_lowercase()
        );

        // If the link itself fails ACL check, must fail even if target passes.
        let link_err = resolve_verified_helper_exe_with(&via_link, |p| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .contains("links")
                .then(|| "user can change link".to_string())
        })
        .unwrap_err();
        assert!(link_err.contains("user can change link"), "{link_err}");

        let _ = std::fs::remove_dir(&link_dir);
        let _ = std::fs::remove_dir_all(&base);
    }
}
