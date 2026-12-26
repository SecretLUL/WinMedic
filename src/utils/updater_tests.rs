use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};

#[test]
fn semver_parse_and_ordering_cases() {
    for (s, maj, min, pat, pre) in [
        (" 1.2.3 ", 1, 2, 3, None),
        ("v0.1.0", 0, 1, 0, None),
        ("V2.10.5", 2, 10, 5, None),
        ("1.0", 1, 0, 0, None),
        ("2", 2, 0, 0, None),
        ("vv1.0.0", 1, 0, 0, None),
        ("v0.2.0-rc1", 0, 2, 0, Some("rc1")),
        ("1.0.0+20260814", 1, 0, 0, None),
        ("v1.2.3-beta.2+sha", 1, 2, 3, Some("beta.2")),
    ] {
        assert_eq!(
            SemVer::parse(s),
            Some(SemVer {
                major: maj,
                minor: min,
                patch: pat,
                pre: pre.map(str::to_string)
            }),
            "{s}"
        );
    }
    for bad in [
        "",
        " ",
        "v",
        "vv",
        "v.1.2",
        "1.abc",
        "1..2",
        "1.2.3.4",
        "1.",
        "-1.0.0",
        "v 1.2.3",
        "999999999999999999999.0.0",
    ] {
        assert_eq!(SemVer::parse(bad), None, "{bad}");
    }
    for (cur, next, exp) in [
        ("0.1.0", "v0.2.0", true),
        ("0.18.1-pre.1", "v0.18.0", false),
        ("0.18.1-pre.1", "v0.18.1", true),
        ("0.19.0-pre.2", "v0.19.0-pre.10", true),
        ("0.19.0-pre.10", "v0.19.0-pre.2", false),
        ("1.0.0-rc1", "v1.0.0", true),
        ("1.0.0", "v1.0.0-rc1", false),
        ("V1.2.3", "v1.2.3", false),
        ("invalid", "v1.0.0", false),
    ] {
        assert_eq!(is_update_available(cur, next), exp, "{cur} -> {next}");
    }
    assert!(SemVer::parse("1.0.0-alpha.beta").unwrap() > SemVer::parse("1.0.0-alpha.1").unwrap());
    assert!(SemVer::parse("1.0.0-alpha.1").unwrap() > SemVer::parse("1.0.0-alpha").unwrap());
}

#[test]
fn release_url_validation_guards() {
    for ok in [
        "https://github.com/SecretLUL/WinMedic/releases/latest",
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0..2.0",
        "https://github.com/SecretLUL/WinMedic/releases?tab=tags#/../notes",
    ] {
        assert!(
            is_safe_release_url(ok) && validate_release_url(ok).is_ok(),
            "{ok}"
        );
    }
    let long = format!(
        "https://github.com/SecretLUL/WinMedic/releases/{}",
        "x".repeat(2100)
    );
    for bad in [
        "",
        "   ",
        long.as_str(),
        "https://evil.example/releases",
        "http://github.com/a/b",
        r"\\server\share",
        "https://github.com/a?x=1&calc",
        "https://github.com/a|calc",
        "https://github.com/a b",
        "https://github.com/SecretLUL/WinMedic/releases/../../evil",
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0/.",
        "https://github.com/SecretLUL/WinMedic/releases/%2e%2e/evil",
        r"https://github.com/SecretLUL\..\..\evil",
    ] {
        assert!(
            !is_safe_release_url(bad) && validate_release_url(bad).is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn check_for_update_outcomes_and_prereleases() {
    let ok = r#"{"tag_name":"v0.2.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0","name":"v0.2.0","body":"notes"}"#;
    let mock = MockCommandRunner::new();
    mock.add_response("curl.exe", CmdOutput::ok(ok));
    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        (info.latest_version.as_str(), info.release_name.as_deref()),
        ("v0.2.0", Some("v0.2.0"))
    );
    let cmd = &mock.executed()[0];
    assert!(
        cmd.starts_with("curl.exe -q ") && cmd.contains(GITHUB_LATEST_RELEASE_URL),
        "{cmd}"
    );

    for out in [
        CmdOutput::ok(
            r#"{"tag_name":"v0.1.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.1.0"}"#,
        ),
        CmdOutput::ok(
            r#"{"tag_name":"v0.9.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0","draft":true}"#,
        ),
        CmdOutput::ok(
            r#"{"tag_name":"v0.9.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0","prerelease":true}"#,
        ),
        CmdOutput::ok(
            r#"{"tag_name":"v0.9.0-pre.1","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0-pre.1"}"#,
        ),
        CmdOutput::ok(r#"{"tag_name":"v0.2.0","html_url":"https://evil.example/pwn&calc"}"#),
        CmdOutput::ok(
            r#"{"tag_name":"v0.2.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/../../evil"}"#,
        ),
        CmdOutput::failed(6, "dns"),
        CmdOutput::ok("<html>404</html>"),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("curl.exe", out);
        assert_eq!(
            check_for_update(&m, "0.1.0", Duration::from_secs(5)).await,
            None
        );
    }

    let list = r#"[
        {"tag_name":"v1.0.0-pre.3","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0-pre.3","draft":true,"prerelease":true},
        {"tag_name":"v1.0.0-pre.2","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0-pre.2","prerelease":true},
        {"tag_name":"v0.19.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.19.0"}
    ]"#;
    let m = MockCommandRunner::new();
    m.add_response("curl.exe", CmdOutput::ok(list));
    assert_eq!(
        check_for_update_with_prereleases(&m, "1.0.0-pre.1", Duration::from_secs(5), true)
            .await
            .unwrap()
            .latest_version,
        "v1.0.0-pre.2"
    );
    assert!(m.executed()[0].contains(GITHUB_RELEASES_URL));
    assert!(parse_release_list(list, "0.19.0", false).is_none());

    let bad_m = MockCommandRunner::new();
    bad_m.add_response("curl.exe", CmdOutput::ok("not-json"));
    assert_eq!(
        check_for_update_outcome(&bad_m, "0.1.0", Duration::from_secs(5), true).await,
        UpdateCheckOutcome::Failed
    );
    let cur_m = MockCommandRunner::new();
    cur_m.add_response("curl.exe", CmdOutput::ok(r#"{"tag_name":"v0.19.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.19.0"}"#));
    assert_eq!(
        check_for_update_outcome(&cur_m, "0.19.0", Duration::from_secs(5), false).await,
        UpdateCheckOutcome::UpToDate
    );
}

#[test]
fn no_test_in_the_tree_launches_a_browser() {
    let bad = crate::utils::test_guard::integration_test_lines_mentioning("launch_browser(");
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn sweep_legacy_update_leftovers_removes_only_plain_old_and_new_files() {
    let dir = crate::utils::test_tmp::TempDir::new("legacy_sweep");
    let exe = dir.join("winmedic.exe");
    let old = dir.join("winmedic.exe.old-v0.19.0");
    let new = dir.join("winmedic.exe.new-v0.20.0");
    let empty_suffix = dir.join("winmedic.exe.old-");
    let other = dir.join("notes.txt");
    for p in [&exe, &old, &new, &empty_suffix, &other] {
        std::fs::write(p, b"x").unwrap();
    }
    assert_eq!(sweep_legacy_update_leftovers(&exe), 2);
    assert!(exe.exists() && empty_suffix.exists() && other.exists());
    assert!(!old.exists() && !new.exists());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let victim = dir.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        let victim_file = victim.join("keep.txt");
        std::fs::write(&victim_file, b"keep").unwrap();
        let junction = dir.join("winmedic.exe.old-v1.0.0");
        let made = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&victim)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success());
        assert_eq!(sweep_legacy_update_leftovers(&exe), 0);
        assert!(junction.symlink_metadata().is_ok() && victim_file.exists());
        let _ = std::fs::remove_dir(&junction);
    }
}
