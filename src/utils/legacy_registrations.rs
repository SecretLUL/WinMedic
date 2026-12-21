//! Taking out of Windows what earlier versions of WinMedic registered there.
//!
//! WinMedic runs while its window is open and at no other time. Up to 1.1 it
//! could also scan in the background, through a scheduled task that started
//! winmedic.exe with the highest rights, and 0.5.0 to 0.6.0 had a "Start with
//! Windows" setting. Both are gone, but an update replaces only the file: a
//! task or a Run entry that was set up stays until something removes it. That
//! is all this module does.

/// The start of the task's name; the account's SID follows.
const HELPER_TASK_NAME: &str = "WinMedicHelper";
/// The Run value older versions wrote for "Start with Windows".
const LEGACY_AUTOSTART_NAME: &str = "WinMedic";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Every name the signed-in account's task can have.
///
/// Tasks in the root folder are machine-wide while settings were per user, so
/// each account had a task of its own.
#[cfg(windows)]
fn helper_task_names() -> Vec<String> {
    let by_sid =
        crate::utils::admin::current_user_sid().map(|sid| format!("{HELPER_TASK_NAME}-{sid}"));
    by_sid
        .into_iter()
        .chain(legacy_helper_task_name())
        .collect()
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

/// The task's name before it was built from the SID
/// (`WinMedicHelper-DOMAIN-USER`).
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

#[cfg(windows)]
fn legacy_helper_task_name() -> Option<String> {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    legacy_helper_task_name_for(&domain, &user)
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

/// The names of the signed-in account's own background scan tasks that exist.
#[cfg(windows)]
fn own_helper_tasks() -> Vec<String> {
    helper_task_names()
        .into_iter()
        .filter(|name| query_helper_task(name).is_some_and(|xml| task_owned_by_current_user(&xml)))
        .collect()
}

/// Delete the signed-in account's background scan task, and say whether there
/// was one. Another account's task is left to that account.
pub fn remove_helper_task() -> Result<bool, String> {
    #[cfg(windows)]
    {
        let tasks = own_helper_tasks();
        for name in &tasks {
            // Only a task that exists and belongs to this account is deleted,
            // so a failure here is a real one (access denied, say) rather
            // than "there was nothing to delete".
            check(
                schtasks(&["/delete", "/tn", name, "/f"])?,
                "Could not delete the scheduled task",
            )?;
        }
        Ok(!tasks.is_empty())
    }

    #[cfg(not(windows))]
    Ok(false)
}

/// End the background scan an older version's task is running right now.
///
/// It runs from the same winmedic.exe, which cannot be deleted while it
/// does: for [`crate::utils::self_remove`]. Best effort, since a task that
/// is idle has nothing to end.
pub fn end_running_helper() {
    #[cfg(windows)]
    for name in own_helper_tasks() {
        let _ = schtasks(&["/end", "/tn", &name]);
    }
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

/// Remove whatever an earlier version registered for this account, and say
/// whether a background scan task was among it.
///
/// Run each time the window opens: the version that registered the task is
/// not the one that finds it.
pub fn clean_up() -> Result<bool, String> {
    let task = remove_helper_task();
    let autostart = remove_legacy_autostart();
    match (task, autostart) {
        (Ok(removed), Ok(_)) => Ok(removed),
        (Err(task), Err(autostart)) => Err(format!("{task}; {autostart}")),
        (Err(e), Ok(_)) | (Ok(_), Err(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `schtasks /query /xml` prints for the task WinMedic registered.
    const TASK: &[u8] =
        include_bytes!("../../tests/fixtures/console/schtasks_query_xml_helper.bin");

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
        let xml = crate::utils::decode::decode_output(TASK);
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
}
