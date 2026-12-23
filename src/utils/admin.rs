/// Check whether the current process has Windows Administrator privileges.
///
/// Uses the Win32 `CheckTokenMembership` API with the well-known Administrators
/// SID (`S-1-5-32-544`). This avoids spawning external processes (`net session`
/// or `whoami`), is non-blocking, instant (~microsecond), and reliable across all
/// Windows language / domain configurations.
#[cfg(windows)]
pub fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::FALSE;
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SECURITY_NT_AUTHORITY,
        SID_IDENTIFIER_AUTHORITY,
    };
    use windows_sys::core::BOOL;

    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x00000020;
    const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x00000220;

    unsafe {
        let nt_authority: SID_IDENTIFIER_AUTHORITY = SECURITY_NT_AUTHORITY;
        let mut admin_group: *mut core::ffi::c_void = core::ptr::null_mut();

        // S-1-5-32-544 (Builtin Administrators Group)
        if AllocateAndInitializeSid(
            &nt_authority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut admin_group,
        ) == FALSE
        {
            return false;
        }

        let mut is_member: BOOL = FALSE;
        let success = CheckTokenMembership(core::ptr::null_mut(), admin_group, &mut is_member);
        FreeSid(admin_group);

        success != FALSE && is_member != FALSE
    }
}

#[cfg(not(windows))]
pub fn is_admin() -> bool {
    false
}

/// Run `f` with the `PSID` of the account this process runs as.
fn with_current_user_sid<T>(
    f: impl FnOnce(windows_sys::Win32::Security::PSID) -> Option<T>,
) -> Option<T> {
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == FALSE {
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, core::ptr::null_mut(), 0, &mut needed);
        // u64 keeps the buffer aligned for the pointer TOKEN_USER starts with.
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
        f(user.User.Sid)
    }
}

/// The SID of the account this process runs as, e.g. `S-1-5-21-...-1001`:
/// the name of its folder in every `$Recycle.Bin`.
pub fn current_user_sid() -> Option<String> {
    with_current_user_sid(|sid| unsafe { sid_to_text(sid) })
}

/// Domain and name of the account this process runs as, resolved directly from
/// the process token (never from mutable environment variables).
pub(crate) fn current_user_account() -> Option<(String, String)> {
    use windows_sys::Win32::Foundation::FALSE;
    use windows_sys::Win32::Security::LookupAccountSidW;

    with_current_user_sid(|sid| {
        let mut name = [0u16; 512];
        let mut domain = [0u16; 512];
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut kind = 0;
        // SAFETY: `sid` is valid for the duration of this closure, and the
        // lengths are those of the buffers.
        let ok = unsafe {
            LookupAccountSidW(
                core::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        };
        if ok == FALSE {
            return None;
        }
        let domain = String::from_utf16_lossy(domain.get(..domain_len as usize)?);
        let name = String::from_utf16_lossy(name.get(..name_len as usize)?);
        (!name.is_empty()).then_some((domain, name))
    })
}

/// Whether this process runs as another account than the one signed in to its
/// session: a standard user started WinMedic and typed an administrator's
/// password, so `HKCU` and the profile folders are the administrator's.
///
/// `false` when Windows does not name either account: only a proven
/// difference takes checks away. Asked once, neither account changes while
/// the process runs.
pub fn runs_as_another_account() -> bool {
    static ANSWER: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(|| {
        let Some((domain, user)) = session_account() else {
            return false;
        };
        // Looking up a domain account can wait for a domain controller, and
        // this runs before the window is up. The own account's name is known
        // here, and on almost every PC it is the one signed in.
        if current_user_account().is_some_and(|(own_domain, own_user)| {
            own_domain.eq_ignore_ascii_case(&domain) && own_user.eq_ignore_ascii_case(&user)
        }) {
            return false;
        }
        differ(
            current_user_sid(),
            account_sid(&format!(r"{domain}\{user}")),
        )
    })
}

fn differ(own: Option<String>, signed_in: Option<String>) -> bool {
    matches!((own, signed_in), (Some(own), Some(signed_in)) if own != signed_in)
}

/// Domain and name of the account signed in to this process's session; `None`
/// in a session nobody is signed in to, such as that of the services.
fn session_account() -> Option<(String, String)> {
    use windows_sys::Win32::System::RemoteDesktop::{WTSDomainName, WTSUserName};
    let user = session_text(WTSUserName)?;
    let domain = session_text(WTSDomainName)?;
    Some((domain, user))
}

/// One text Windows keeps about this process's session; `None` when empty.
fn session_text(
    class: windows_sys::Win32::System::RemoteDesktop::WTS_INFO_CLASS,
) -> Option<String> {
    use windows_sys::Win32::Foundation::FALSE;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSFreeMemory, WTSQuerySessionInformationW,
    };

    let mut text: *mut u16 = core::ptr::null_mut();
    let mut bytes = 0u32;
    // SAFETY: on success `text` is a NUL-terminated string that is freed once,
    // after it was copied.
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            class,
            &mut text,
            &mut bytes,
        ) == FALSE
            || text.is_null()
        {
            return None;
        }
        let len = (0..bytes as usize / 2)
            .take_while(|&i| *text.add(i) != 0)
            .count();
        let value = String::from_utf16_lossy(core::slice::from_raw_parts(text, len));
        WTSFreeMemory(text.cast());
        (!value.is_empty()).then_some(value)
    }
}

/// The SID of the user account `domain\name`; `None` when Windows does not
/// know it, or knows something else than a user under that name.
fn account_sid(account: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::FALSE;
    use windows_sys::Win32::Security::{LookupAccountNameW, SidTypeUser};

    let account = wide(account);
    // The longest SID has 68 bytes; u64 keeps it aligned.
    let mut sid = [0u64; 16];
    let mut sid_len = size_of_val(&sid) as u32;
    let mut domain = [0u16; 512];
    let mut domain_len = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: the lengths are those of the buffers.
    let ok = unsafe {
        LookupAccountNameW(
            core::ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == FALSE || kind != SidTypeUser {
        return None;
    }
    // SAFETY: Windows has just written a SID there.
    unsafe { sid_to_text(sid.as_mut_ptr().cast()) }
}

/// `S-1-5-...` for `sid`.
///
/// # Safety
/// `sid` has to point to a valid SID.
unsafe fn sid_to_text(sid: windows_sys::Win32::Security::PSID) -> Option<String> {
    use windows_sys::Win32::Foundation::{FALSE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    unsafe {
        let mut text: *mut u16 = core::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == FALSE {
            return None;
        }
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(core::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Some(sid)
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_admin_does_not_panic() {
        // Must execute cleanly without error or panic
        let _ = is_admin();
    }

    #[test]
    fn the_current_account_has_a_sid() {
        let sid = current_user_sid().expect("the process token names its user");
        assert!(sid.starts_with("S-1-5-"), "{sid}");
    }

    /// The name Windows gives an account leads back to the same SID: if it
    /// did not, WinMedic would leave checks out for its own user.
    #[test]
    fn the_own_account_is_not_another_one() {
        let (domain, user) = current_user_account().expect("the own account has a name");
        let looked_up = account_sid(&format!(r"{domain}\{user}"));
        assert!(!differ(current_user_sid(), looked_up));
    }

    #[test]
    fn only_two_known_accounts_can_differ() {
        let sid = |text: &str| Some(text.to_string());
        for (own, signed_in, expected) in [
            (sid("S-1-5-21-1-500"), sid("S-1-5-21-1-1001"), true),
            (sid("S-1-5-21-1-500"), sid("S-1-5-21-1-500"), false),
            (sid("S-1-5-21-1-500"), None, false),
            (None, sid("S-1-5-21-1-1001"), false),
        ] {
            let case = format!("{own:?} {signed_in:?}");
            assert_eq!(differ(own, signed_in), expected, "{case}");
        }
    }
}
