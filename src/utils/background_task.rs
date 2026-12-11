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
    legacy_helper_task_name()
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

/// The older env-based task name (`WinMedicHelper-DOMAIN-USER`), kept only
/// for cleaning up pre-existing tasks registered by older releases or as a
/// fallback if the token SID cannot be read.
fn legacy_helper_task_name() -> String {
    let account = format!(
        "{}-{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let account: String = account
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{HELPER_TASK_NAME}-{account}")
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

/// Create or replace the helper task so that it runs the canonicalized `exe`.
#[cfg(windows)]
fn register_helper_task(exe: &Path, frequency_hours: u32) -> Result<(), String> {
    if let Some(problem) = helper_location_problem(exe) {
        return Err(problem);
    }
    let canonical = std::fs::canonicalize(exe)
        .map(|resolved| crate::utils::acl::plain(&resolved))
        .map_err(|e| format!("{} could not be resolved ({e})", exe.display()))?;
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
    let legacy = legacy_helper_task_name();
    if legacy != name && query_helper_task(&legacy).is_some() {
        let _ = schtasks(&["/delete", "/tn", &legacy, "/f"]);
    }
    Ok(())
}

/// Delete the helper task, if there is one (including any legacy env-named task).
#[cfg(windows)]
fn delete_helper_task() -> Result<(), String> {
    let name = helper_task_name();
    let legacy = legacy_helper_task_name();
    if query_helper_task(&name).is_some() {
        // Only a task that exists is deleted, so a failure here is a real
        // one (access denied, say) rather than "there was nothing to delete".
        check(
            schtasks(&["/delete", "/tn", &name, "/f"])?,
            "Could not delete the scheduled task",
        )?;
    }
    if legacy != name && query_helper_task(&legacy).is_some() {
        check(
            schtasks(&["/delete", "/tn", &legacy, "/f"])?,
            "Could not delete the scheduled task",
        )?;
    }
    Ok(())
}

/// End the background scan the task is running right now, if it is one.
///
/// It runs from the same winmedic.exe, which cannot be deleted while it
/// does: for [`crate::utils::self_remove`]. Best effort, since a task that
/// is idle has nothing to end.
pub fn end_running_helper() {
    #[cfg(windows)]
    {
        let name = helper_task_name();
        if query_helper_task(&name).is_some() {
            let _ = schtasks(&["/end", "/tn", &name]);
        }
        let legacy = legacy_helper_task_name();
        if legacy != name && query_helper_task(&legacy).is_some() {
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
}
