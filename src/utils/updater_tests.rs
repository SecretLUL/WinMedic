use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};

#[test]
fn test_semver_parsing_standard() {
    let v = SemVer::parse("1.2.3").unwrap();
    assert_eq!(
        v,
        SemVer {
            major: 1,
            minor: 2,
            patch: 3,
            pre: None
        }
    );

    let v_prefix = SemVer::parse("v0.1.0").unwrap();
    assert_eq!(
        v_prefix,
        SemVer {
            major: 0,
            minor: 1,
            patch: 0,
            pre: None
        }
    );

    let v_upper = SemVer::parse("V2.10.5").unwrap();
    assert_eq!(
        v_upper,
        SemVer {
            major: 2,
            minor: 10,
            patch: 5,
            pre: None
        }
    );
}

#[test]
fn test_semver_parsing_short_and_prerelease() {
    let v_short = SemVer::parse("1.0").unwrap();
    assert_eq!(
        v_short,
        SemVer {
            major: 1,
            minor: 0,
            patch: 0,
            pre: None
        }
    );

    let v_single = SemVer::parse("2").unwrap();
    assert_eq!(
        v_single,
        SemVer {
            major: 2,
            minor: 0,
            patch: 0,
            pre: None
        }
    );

    let v_rc = SemVer::parse("v0.2.0-rc1").unwrap();
    assert_eq!(
        v_rc,
        SemVer {
            major: 0,
            minor: 2,
            patch: 0,
            pre: Some("rc1".to_string())
        }
    );

    // Build metadata is dropped entirely; it never affects precedence.
    let v_build = SemVer::parse("1.0.0+20260814").unwrap();
    assert_eq!(
        v_build,
        SemVer {
            major: 1,
            minor: 0,
            patch: 0,
            pre: None
        }
    );
}

#[test]
fn test_semver_prerelease_sorts_below_final() {
    let rc = SemVer::parse("1.0.0-rc1").unwrap();
    let final_release = SemVer::parse("1.0.0").unwrap();

    assert!(final_release.is_newer_than(&rc));
    assert!(!rc.is_newer_than(&final_release));
    // A user on a release candidate must still be offered the final build.
    assert!(is_update_available("1.0.0-rc1", "v1.0.0"));
    assert!(!is_update_available("1.0.0", "v1.0.0-rc1"));
}

/// What release.yml's pre-release tick ships: `-pre.N` behind the next
/// version. Whoever runs one is offered nothing older and every release
/// from that version on.
#[test]
fn a_pre_release_build_is_offered_the_releases_after_it() {
    assert_eq!(
        SemVer::parse("0.18.1-pre.1"),
        Some(SemVer {
            major: 0,
            minor: 18,
            patch: 1,
            pre: Some("pre.1".to_string())
        })
    );
    assert!(!is_update_available("0.18.1-pre.1", "v0.18.0"));
    assert!(is_update_available("0.18.1-pre.1", "v0.18.1"));
    assert!(is_update_available("0.18.1-pre.1", "v0.19.0"));
}

#[test]
fn test_semver_prerelease_numeric_ordering() {
    let pre2 = SemVer::parse("0.19.0-pre.2").unwrap();
    let pre10 = SemVer::parse("0.19.0-pre.10").unwrap();
    assert!(pre10.is_newer_than(&pre2));
    assert!(!pre2.is_newer_than(&pre10));
    assert!(is_update_available("0.19.0-pre.2", "v0.19.0-pre.10"));
    assert!(!is_update_available("0.19.0-pre.10", "v0.19.0-pre.2"));

    // SemVer 2.0.0 §11.4: numeric identifiers sort below alphanumeric ones,
    // and more dot-separated fields outrank fewer when prefixes match.
    let alpha = SemVer::parse("1.0.0-alpha").unwrap();
    let alpha1 = SemVer::parse("1.0.0-alpha.1").unwrap();
    let alpha_beta = SemVer::parse("1.0.0-alpha.beta").unwrap();
    assert!(alpha1 > alpha);
    assert!(alpha_beta > alpha1);
}

#[test]
fn test_semver_parsing_invalid() {
    assert_eq!(SemVer::parse(""), None);
    assert_eq!(SemVer::parse("invalid"), None);
    assert_eq!(SemVer::parse("v"), None);
    assert_eq!(SemVer::parse("v.1.2"), None);
    assert_eq!(SemVer::parse("a.b.c"), None);
    // Non-numeric minor/patch or extra dot segments must fail instead of
    // silently coercing to 0.
    assert_eq!(SemVer::parse("1.abc"), None);
    assert_eq!(SemVer::parse("1.2.xyz"), None);
    assert_eq!(SemVer::parse("1..2"), None);
    assert_eq!(SemVer::parse("1.2.3.4"), None);
}

#[test]
fn test_semver_comparison() {
    let v1 = SemVer::parse("0.1.0").unwrap();
    let v2 = SemVer::parse("0.2.0").unwrap();
    let v3 = SemVer::parse("1.0.0").unwrap();
    let v4 = SemVer::parse("0.1.1").unwrap();

    assert!(v2.is_newer_than(&v1));
    assert!(v3.is_newer_than(&v2));
    assert!(v4.is_newer_than(&v1));
    assert!(!v1.is_newer_than(&v2));
    assert!(!v1.is_newer_than(&v1));
}

#[test]
fn test_is_update_available() {
    assert!(is_update_available("0.1.0", "v0.2.0"));
    assert!(is_update_available("v0.1.0", "0.1.1"));
    assert!(is_update_available("0.1.0", "v1.0.0-rc1"));
    assert!(!is_update_available("0.2.0", "v0.2.0"));
    assert!(!is_update_available("1.0.0", "v0.9.9"));
    assert!(!is_update_available("invalid", "v1.0.0"));
    assert!(!is_update_available("1.0.0", "invalid"));
}

#[tokio::test]
async fn test_check_for_update_success_newer() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.2.0",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0",
        "name": "WinMedic v0.2.0",
        "body": "New System Cleaner and Auto-Updater",
        "draft": false,
        "prerelease": false
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5))
        .await
        .expect("expected UpdateInfo");

    assert_eq!(info.current_version, "0.1.0");
    assert_eq!(info.latest_version, "v0.2.0");
    assert_eq!(
        info.release_url,
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
    );
    assert_eq!(info.release_name, Some("WinMedic v0.2.0".to_string()));
    assert_eq!(
        info.release_body,
        Some("New System Cleaner and Auto-Updater".to_string())
    );

    let executed = mock.executed();
    assert_eq!(executed.len(), 1);
    // First, or curl has read the user's .curlrc by then.
    assert!(executed[0].starts_with("curl.exe -q "), "{}", executed[0]);
    assert!(executed[0].contains("User-Agent: WinMedic"));
    assert!(executed[0].contains("Accept: application/vnd.github.v3+json"));
    assert!(executed[0].contains(GITHUB_LATEST_RELEASE_URL));
}

#[tokio::test]
async fn test_check_for_update_already_up_to_date() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.1.0",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.1.0",
        "name": "WinMedic v0.1.0",
        "body": "Initial Release",
        "draft": false,
        "prerelease": false
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(info, None);
}

#[tokio::test]
async fn test_check_for_update_command_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "curl.exe",
        CmdOutput::failed(6, "curl: (6) Could not resolve host"),
    );

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(info, None);
}

#[tokio::test]
async fn test_check_for_update_invalid_json() {
    let mock = MockCommandRunner::new();
    mock.add_response("curl.exe", CmdOutput::ok("<html>404 Not Found</html>"));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(info, None);
}

#[tokio::test]
async fn test_check_for_update_draft_release_ignored() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.9.0",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0",
        "name": "Draft Release",
        "body": "Draft",
        "draft": true,
        "prerelease": false
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(info, None);
}

#[tokio::test]
async fn test_check_for_update_prerelease_ignored() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.9.0",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.9.0",
        "name": "Release Candidate",
        "body": "RC",
        "draft": false,
        "prerelease": true
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(
        info, None,
        "prereleases must not be offered to stable users"
    );
}

#[tokio::test]
async fn test_check_for_update_rejects_offsite_release_url() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.2.0",
        "html_url": "https://evil.example/pwn?a=1&calc",
        "name": "Tampered",
        "body": "Tampered",
        "draft": false,
        "prerelease": false
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
    assert_eq!(info, None);
}

#[test]
fn test_is_safe_release_url() {
    assert!(is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0"
    ));

    // Wrong host / scheme.
    assert!(!is_safe_release_url("https://evil.example/releases"));
    assert!(!is_safe_release_url("http://github.com/a/b"));
    assert!(!is_safe_release_url("file://github.com/a/b"));
    assert!(!is_safe_release_url(r"\\server\share"));

    // cmd.exe metacharacters must never reach a shell.
    assert!(!is_safe_release_url("https://github.com/a?x=1&calc"));
    assert!(!is_safe_release_url("https://github.com/a|calc"));
    assert!(!is_safe_release_url("https://github.com/a^calc"));
    assert!(!is_safe_release_url("https://github.com/a>out.txt"));
    assert!(!is_safe_release_url("https://github.com/a b"));

    // A `.` or `..` segment is removed by curl and by browsers, so the page
    // or file they reach would not be the one that was checked.
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/download/../../../../other/repo/releases/download/v1/x.exe"
    ));
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/./tag/v0.2.0"
    ));
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0/.."
    ));
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0/."
    ));
    assert!(!is_safe_release_url("https://github.com/.."));
    // Encoded dots are not `.` segments, but `%` is refused, so they fail too.
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/%2e%2e/x"
    ));
    assert!(!is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/%2E%2E/x"
    ));
    // A backslash is a path separator to some clients, so `..\..\` climbs too.
    assert!(!is_safe_release_url(
        r"https://github.com/SecretLUL/..\..\evil"
    ));
    assert!(!is_safe_release_url(
        r"https://github.com/SecretLUL/WinMedic\releases"
    ));
    // Only whole segments count: a dot inside a name is an ordinary character.
    assert!(is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0..2.0"
    ));
    // A query or fragment is not part of the path, so it is not checked.
    assert!(is_safe_release_url(
        "https://github.com/SecretLUL/WinMedic/releases#/../changelog"
    ));
}

#[test]
fn test_launch_browser_empty_url() {
    let res = validate_release_url("");
    assert!(res.is_err());
}

#[test]
fn test_launch_browser_rejects_unsafe_url() {
    assert!(validate_release_url("https://github.com/a&calc").is_err());
    assert!(validate_release_url("https://evil.example/x").is_err());
}

// ------------------------------------------------------ release assets

const DOWNLOAD_BASE: &str = "https://github.com/SecretLUL/WinMedic/releases/download/v0.3.3";

fn asset(name: &str, size: u64) -> ReleaseAsset {
    ReleaseAsset {
        name: name.to_string(),
        browser_download_url: format!("{}/{}", DOWNLOAD_BASE, name),
        size,
    }
}

#[test]
fn the_binary_and_its_checksum_are_picked_out_of_a_release() {
    let assets = vec![
        asset("winmedic-v0.3.3.exe.sha256", 84),
        asset("winmedic-v0.3.3.exe", 4_200_000),
    ];

    let picked = pick_update_download(&assets).expect("expected a download pair");
    assert_eq!(picked.binary_name, "winmedic-v0.3.3.exe");
    assert_eq!(
        picked.binary_url,
        format!("{}/winmedic-v0.3.3.exe", DOWNLOAD_BASE)
    );
    assert_eq!(
        picked.checksum_url,
        format!("{}/winmedic-v0.3.3.exe.sha256", DOWNLOAD_BASE)
    );
    assert_eq!(picked.size, 4_200_000);
}

/// The checksum is the entire basis for replacing an executable that later
/// runs as Administrator, so a release without one is not installable.
#[test]
fn a_release_without_a_checksum_offers_no_download() {
    let assets = vec![asset("winmedic-v0.3.3.exe", 4_200_000)];
    assert_eq!(pick_update_download(&assets), None);

    // A checksum for some *other* file is not this binary's checksum.
    let mismatched = vec![
        asset("winmedic-v0.3.3.exe", 4_200_000),
        asset("winmedic-v0.3.2.exe.sha256", 84),
    ];
    assert_eq!(pick_update_download(&mismatched), None);
}

#[test]
fn a_release_with_no_windows_binary_offers_no_download() {
    let assets = vec![
        asset("winmedic-v0.3.3-source.zip", 900),
        asset("README.md", 100),
    ];
    assert_eq!(pick_update_download(&assets), None);
}

/// The download URL is attacker-controlled input in exactly the same way
/// the release page URL is, and gets the same allow-list.
#[test]
fn a_download_url_outside_the_release_download_path_is_refused() {
    for hostile in [
        "https://evil.example/releases/download/v1/winmedic-v0.3.3.exe",
        // Right host, wrong path: a repository blob is not a release asset.
        "https://github.com/SecretLUL/WinMedic/raw/main/winmedic-v0.3.3.exe",
        // Another account's releases are still not this project's.
        "https://github.com/attacker/WinMedic/releases/download/v1/winmedic-v0.3.3.exe",
        // Downgraded scheme.
        "http://github.com/SecretLUL/WinMedic/releases/download/v1/winmedic-v0.3.3.exe",
        // Dot segments climb out of the download path into another account's
        // releases, which curl would resolve before sending the request.
        "https://github.com/SecretLUL/WinMedic/releases/download/v0.3.3/../../../../attacker/WinMedic/releases/download/v1/winmedic-v0.3.3.exe",
        // The same climb with backslashes, for a client that reads them as separators.
        r"https://github.com/SecretLUL/WinMedic/releases/download/v0.3.3\..\..\..\..\attacker\WinMedic\releases\download\v1\winmedic-v0.3.3.exe",
    ] {
        let assets = vec![
            ReleaseAsset {
                name: "winmedic-v0.3.3.exe".to_string(),
                browser_download_url: hostile.to_string(),
                size: 100,
            },
            asset("winmedic-v0.3.3.exe.sha256", 84),
        ];
        assert_eq!(
            pick_update_download(&assets),
            None,
            "accepted a binary from {}",
            hostile
        );
    }

    // A safe binary paired with an off-site checksum is no better: the
    // digest would then come from wherever the response pointed.
    let assets = vec![
        asset("winmedic-v0.3.3.exe", 100),
        ReleaseAsset {
            name: "winmedic-v0.3.3.exe.sha256".to_string(),
            browser_download_url: "https://evil.example/x.sha256".to_string(),
            size: 84,
        },
    ];
    assert_eq!(pick_update_download(&assets), None);
}

#[test]
fn an_absurdly_large_asset_is_refused() {
    let assets = vec![
        asset("winmedic-v0.3.3.exe", MAX_UPDATE_BYTES + 1),
        asset("winmedic-v0.3.3.exe.sha256", 84),
    ];
    assert_eq!(pick_update_download(&assets), None);
}

/// The asset name becomes a file name beside the running executable, so a
/// separator or a `..` in it would choose where the download lands.
#[test]
fn an_asset_name_that_could_escape_a_directory_is_refused() {
    for hostile in [
        "..\\..\\Windows\\System32\\winmedic.exe",
        "../../winmedic.exe",
        "winmedic/../../evil.exe",
        "C:\\Windows\\winmedic.exe",
        "winmedic .exe",
        ".winmedic.exe",
    ] {
        assert!(
            !is_safe_asset_name(hostile),
            "'{}' was accepted as a file name",
            hostile
        );
    }

    assert!(is_safe_asset_name("winmedic-v0.3.3.exe"));
    assert!(is_safe_asset_name("winmedic-v0.3.3.exe.sha256"));
    assert!(is_safe_asset_name("winmedic_v1-0-0.exe"));
    assert!(!is_safe_asset_name(""));
    assert!(!is_safe_asset_name(&"a".repeat(129)));
}

#[test]
fn is_safe_download_url_inherits_the_release_url_rules() {
    assert!(is_safe_download_url(&format!(
        "{}/winmedic-v0.3.3.exe",
        DOWNLOAD_BASE
    )));
    // Shell metacharacters are rejected here just as they are on the page
    // URL — the download URL reaches a process too.
    assert!(!is_safe_download_url(&format!(
        "{}/winmedic.exe&calc",
        DOWNLOAD_BASE
    )));
    assert!(!is_safe_download_url(&format!(
        "{}/winmedic .exe",
        DOWNLOAD_BASE
    )));
    // So are dot segments and backslashes, which would move the download
    // out of the release's own directory.
    assert!(!is_safe_download_url(&format!(
        "{}/../winmedic-v0.3.3.exe",
        DOWNLOAD_BASE
    )));
    assert!(!is_safe_download_url(&format!(
        r"{}\winmedic-v0.3.3.exe",
        DOWNLOAD_BASE
    )));
    assert!(!is_safe_download_url(
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.3.3"
    ));
}

// ------------------------------------------------------ checksum files

#[test]
fn the_workflows_own_checksum_layout_parses() {
    // Exactly what .github/workflows/release.yml writes.
    let hash = "3b1f2a".to_string() + &"0".repeat(58);
    let manifest = format!("{}  winmedic-v0.3.3.exe\n", hash);

    assert_eq!(
        parse_sha256_manifest(&manifest, "winmedic-v0.3.3.exe").unwrap(),
        hash
    );
}

#[test]
fn checksum_variants_and_junk_are_told_apart() {
    let hash = "a".repeat(64);

    // sha256sum binary mode, single space, and a bare digest.
    assert!(parse_sha256_manifest(&format!("{} *winmedic.exe", hash), "winmedic.exe").is_ok());
    assert!(parse_sha256_manifest(&format!("{} winmedic.exe", hash), "winmedic.exe").is_ok());
    assert!(parse_sha256_manifest(&hash, "winmedic.exe").is_ok());
    // Case in the digest does not matter; case in the name does not either.
    assert_eq!(
        parse_sha256_manifest(
            &format!("{}  WinMedic.exe", hash.to_uppercase()),
            "winmedic.exe"
        )
        .unwrap(),
        hash
    );

    // A digest that is not one, a truncated one, and an empty file.
    assert!(parse_sha256_manifest("not-a-hash  winmedic.exe", "winmedic.exe").is_err());
    assert!(
        parse_sha256_manifest(&format!("{}  winmedic.exe", "a".repeat(63)), "winmedic.exe")
            .is_err()
    );
    assert!(parse_sha256_manifest("", "winmedic.exe").is_err());
    assert!(parse_sha256_manifest("   \n\n", "winmedic.exe").is_err());
    // A manifest for a different artifact must not vouch for this one.
    assert!(parse_sha256_manifest(&format!("{}  other.exe", hash), "winmedic.exe").is_err());
}

#[test]
fn is_sha256_hex_accepts_only_a_full_digest() {
    assert!(is_sha256_hex(&"0".repeat(64)));
    assert!(is_sha256_hex(&"F".repeat(64)));
    assert!(!is_sha256_hex(&"0".repeat(63)));
    assert!(!is_sha256_hex(&"0".repeat(65)));
    assert!(!is_sha256_hex(&"g".repeat(64)));
    assert!(!is_sha256_hex(""));
}

// --------------------------------------------- assets through the check

#[tokio::test]
async fn a_release_with_assets_carries_its_download_through_the_check() {
    let mock = MockCommandRunner::new();
    let payload = format!(
        r#"{{
            "tag_name": "v0.3.3",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.3.3",
            "draft": false,
            "prerelease": false,
            "assets": [
                {{"name": "winmedic-v0.3.3.exe", "browser_download_url": "{base}/winmedic-v0.3.3.exe", "size": 4200000}},
                {{"name": "winmedic-v0.3.3.exe.sha256", "browser_download_url": "{base}/winmedic-v0.3.3.exe.sha256", "size": 84}}
            ]
        }}"#,
        base = DOWNLOAD_BASE
    );
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.3.2", Duration::from_secs(5))
        .await
        .expect("expected UpdateInfo");

    let download = info.download.expect("expected a verifiable download");
    assert_eq!(download.binary_name, "winmedic-v0.3.3.exe");
    assert!(download.checksum_url.ends_with(".sha256"));
}

/// An older release, or one uploaded by hand without a checksum, is still
/// worth telling the user about — it just cannot be installed in place.
#[tokio::test]
async fn a_release_without_assets_is_still_offered_via_the_browser() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.3.3",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.3.3",
        "draft": false,
        "prerelease": false
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.3.2", Duration::from_secs(5))
        .await
        .expect("expected UpdateInfo");

    assert_eq!(info.download, None);
    assert_eq!(
        info.release_url,
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.3.3"
    );
}

/// A tampered response that keeps a legitimate release page but points the
/// download somewhere else must not produce an installable update.
#[tokio::test]
async fn a_tampered_asset_url_downgrades_the_update_to_the_browser_flow() {
    let mock = MockCommandRunner::new();
    let payload = r#"{
        "tag_name": "v0.3.3",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.3.3",
        "draft": false,
        "prerelease": false,
        "assets": [
            {"name": "winmedic-v0.3.3.exe", "browser_download_url": "https://evil.example/winmedic.exe", "size": 4200000},
            {"name": "winmedic-v0.3.3.exe.sha256", "browser_download_url": "https://evil.example/winmedic.exe.sha256", "size": 84}
        ]
    }"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info = check_for_update(&mock, "0.3.2", Duration::from_secs(5))
        .await
        .expect("expected UpdateInfo");

    assert_eq!(
        info.download, None,
        "an off-site asset URL must never become an installable download"
    );
}

#[tokio::test]
async fn check_for_update_with_prereleases_picks_highest_non_draft_release() {
    let mock = MockCommandRunner::new();
    let payload = r#"[
        {
            "tag_name": "v1.0.0-pre.3",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0-pre.3",
            "draft": true,
            "prerelease": true
        },
        {
            "tag_name": "v1.0.0-pre.2",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0-pre.2",
            "draft": false,
            "prerelease": true,
            "assets": [
                {"name": "winmedic-v1.0.0-pre.2.exe", "browser_download_url": "https://github.com/SecretLUL/WinMedic/releases/download/v1.0.0-pre.2/winmedic-v1.0.0-pre.2.exe", "size": 4200000},
                {"name": "winmedic-v1.0.0-pre.2.exe.sha256", "browser_download_url": "https://github.com/SecretLUL/WinMedic/releases/download/v1.0.0-pre.2/winmedic-v1.0.0-pre.2.exe.sha256", "size": 93}
            ]
        },
        {
            "tag_name": "v0.19.0",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.19.0",
            "draft": false,
            "prerelease": false
        }
    ]"#;
    mock.add_response("curl.exe", CmdOutput::ok(payload));

    let info =
        check_for_update_with_prereleases(&mock, "1.0.0-pre.1", Duration::from_secs(5), true)
            .await
            .expect("expected pre.2 update for pre.1");
    assert_eq!(info.latest_version, "v1.0.0-pre.2");
    assert!(info.download.is_some());
    assert!(
        mock.executed()
            .iter()
            .any(|cmd| cmd.contains(GITHUB_RELEASES_URL)),
        "pre-release check must query GITHUB_RELEASES_URL"
    );

    // Stable 1.0.0 outranks 1.0.0-pre.2 even when listed after it.
    let with_stable = r#"[
        {
            "tag_name": "v1.0.0-pre.2",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0-pre.2",
            "draft": false,
            "prerelease": true
        },
        {
            "tag_name": "v1.0.0",
            "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0",
            "draft": false,
            "prerelease": false
        }
    ]"#;
    let picked = parse_release_list(with_stable, "1.0.0-pre.1", true).expect("expected 1.0.0");
    assert_eq!(picked.latest_version, "v1.0.0");

    // Pre-release opt-out ignores pre-release entries even in a list response.
    let stable_only = parse_release_list(payload, "0.19.0", false);
    assert!(stable_only.is_none());

    // Unsafe URL on a newer pre-release is skipped cleanly.
    let hostile = r#"[
        {
            "tag_name": "v2.0.0-pre.1",
            "html_url": "https://evil.example/winmedic",
            "draft": false,
            "prerelease": true
        }
    ]"#;
    assert!(parse_release_list(hostile, "1.0.0", true).is_none());
}

#[tokio::test]
async fn check_for_update_outcome_distinguishes_up_to_date_from_failure() {
    let up_to_date_mock = MockCommandRunner::new();
    up_to_date_mock.add_response(
        "curl.exe",
        CmdOutput::ok(
            r#"{"tag_name": "v0.19.0", "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v0.19.0", "draft": false, "prerelease": false}"#,
        ),
    );
    assert_eq!(
        check_for_update_outcome(&up_to_date_mock, "0.19.0", Duration::from_secs(5), false).await,
        UpdateCheckOutcome::UpToDate
    );

    let failed_mock = MockCommandRunner::new();
    failed_mock.add_response(
        "curl.exe",
        CmdOutput::failed(6, "curl: (6) Could not resolve host"),
    );
    assert_eq!(
        check_for_update_outcome(&failed_mock, "0.19.0", Duration::from_secs(5), true).await,
        UpdateCheckOutcome::Failed
    );

    let malformed_mock = MockCommandRunner::new();
    malformed_mock.add_response("curl.exe", CmdOutput::ok("not-json"));
    assert_eq!(
        check_for_update_outcome(&malformed_mock, "0.19.0", Duration::from_secs(5), true).await,
        UpdateCheckOutcome::Failed
    );
}

/// No test may call [`launch_browser`]: it hands the URL to the OS, so an
/// assertion on its return value opens a real browser window on whoever runs
/// the suite — every run, once per call, across parallel test binaries.
/// [`validate_release_url`] carries the entire acceptance rule, so there is
/// never a reason to reach for the launching one in a test.
#[test]
fn no_test_in_the_tree_launches_a_browser() {
    let offenders = crate::utils::test_guard::integration_test_lines_mentioning("launch_browser(");

    assert!(
        offenders.is_empty(),
        "these tests would open a browser window; assert on validate_release_url instead: {:?}",
        offenders
    );
}

#[test]
fn semver_handles_adversarial_and_boundary_inputs() {
    let valid_cases = [
        ("  1.2.3  ", 1, 2, 3, None),
        ("\t\n\r  v2.4.6 \n\t", 2, 4, 6, None),
        (" \r\n v0.0.1-rc1 \t", 0, 0, 1, Some("rc1")),
        ("v1.2.3-beta.2+20260814", 1, 2, 3, Some("beta.2")),
        ("1.0.0-rc.1+sha.5114f85", 1, 0, 0, Some("rc.1")),
        (
            "V0.3.0-nightly-2026-08-14",
            0,
            3,
            0,
            Some("nightly-2026-08-14"),
        ),
        ("vv1.0.0", 1, 0, 0, None),
        ("VVV2.1.0", 2, 1, 0, None),
        ("0", 0, 0, 0, None),
        ("0.0.0", 0, 0, 0, None),
        ("9999.8888.7777", 9999, 8888, 7777, None),
    ];
    for (input, major, minor, patch, pre) in valid_cases {
        assert_eq!(
            SemVer::parse(input),
            Some(SemVer {
                major,
                minor,
                patch,
                pre: pre.map(str::to_string),
            }),
            "failed to parse '{input}'"
        );
    }

    let invalid_cases = [
        "   ",
        "\t\n",
        "V",
        "vv",
        "VVV",
        "v_1.0.0",
        ".",
        "..",
        "...",
        ".1.2",
        "-1.0.0",
        "v-1.0.0",
        "1.",
        "1.2.",
        "1.-2.3",
        "99999999999999999999999999999.0.0",
        "!@#$%^&*()",
        "v 1.2.3",
    ];
    for input in invalid_cases {
        assert_eq!(SemVer::parse(input), None, "expected None for '{input}'");
    }

    let update_cases = [
        ("0.0.0", "0.0.1", true),
        ("0.0.0", "1.0.0", true),
        ("1.0.0-beta", "1.0.0", true),
        ("1.0.0", "1.0.0-rc1", false),
        ("V1.2.3", "v1.2.3", false),
        ("0.0.1", "0.0.0", false),
        ("", "", false),
        ("1.0.0", "", false),
        ("", "1.0.0", false),
    ];
    for (current, latest, expected) in update_cases {
        assert_eq!(
            is_update_available(current, latest),
            expected,
            "is_update_available('{current}', '{latest}')"
        );
    }
}

#[tokio::test]
async fn check_for_update_handles_hostile_api_responses_and_minimal_or_large_payloads() {
    let rejected_responses = [
        (
            "timeout",
            CmdOutput::failed(28, "curl: (28) Operation timed out"),
        ),
        ("404_json", CmdOutput::ok(r#"{"message": "Not Found"}"#)),
        (
            "403_rate_limit",
            CmdOutput::ok(r#"{"message": "API rate limit exceeded"}"#),
        ),
        (
            "truncated_json",
            CmdOutput::ok(r#"{"tag_name": "v0.2.0", "html_"#),
        ),
        ("empty_stdout", CmdOutput::ok("")),
        (
            "html_500",
            CmdOutput::ok("<!DOCTYPE html><html><body>500</body></html>"),
        ),
        (
            "older_version",
            CmdOutput::ok(
                r#"{"tag_name":"v0.0.9","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v0.0.9"}"#,
            ),
        ),
    ];
    for (label, output) in rejected_responses {
        let mock = MockCommandRunner::new();
        mock.add_response("curl.exe", output);
        assert_eq!(
            check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await,
            None,
            "case '{label}' must safely return None"
        );
    }

    // Minimal payload with optional fields omitted.
    let mock_min = MockCommandRunner::new();
    mock_min.add_response(
        "curl.exe",
        CmdOutput::ok(
            r#"{"tag_name":"v1.0.0","html_url":"https://github.com/SecretLUL/WinMedic/releases/tag/v1.0.0"}"#,
        ),
    );
    let min_info = check_for_update(&mock_min, "0.9.0", Duration::from_secs(10))
        .await
        .expect("minimal payload should parse");
    assert_eq!(min_info.latest_version, "v1.0.0");
    assert_eq!(min_info.release_name, None);
    assert_eq!(min_info.release_body, None);
    let executed = mock_min.executed();
    assert!(executed[0].contains(" -s "));
    assert!(executed[0].contains("--max-time 10"));

    // Large 64 KiB Unicode payload parses without truncation or panic.
    let mock_big = MockCommandRunner::new();
    let big_body = "A".repeat(65_536) + " — äöüß € §";
    let payload = serde_json::json!({
        "tag_name": "v2.0.0",
        "html_url": "https://github.com/SecretLUL/WinMedic/releases/tag/v2.0.0",
        "name": "WinMedic 2.0",
        "body": big_body,
        "draft": false,
        "prerelease": false
    })
    .to_string();
    mock_big.add_response("curl.exe", CmdOutput::ok(payload));
    let big_info = check_for_update(&mock_big, "1.0.0", Duration::from_secs(5))
        .await
        .expect("large payload should parse");
    assert_eq!(big_info.latest_version, "v2.0.0");
    assert!(big_info.release_body.unwrap().len() > 65_536);
}

#[tokio::test]
async fn check_for_update_drops_release_url_with_dot_segments_or_backslashes() {
    for html_url in [
        "https://github.com/SecretLUL/WinMedic/releases/../../../attacker/WinMedic/releases/tag/v9.9.9",
        "https://github.com/SecretLUL/WinMedic/releases/tag/v9.9.9/..",
        r"https://github.com/SecretLUL\..\attacker\WinMedic\releases\tag\v9.9.9",
    ] {
        let mock = MockCommandRunner::new();
        let payload = serde_json::json!({
            "tag_name": "v9.9.9",
            "html_url": html_url,
            "draft": false,
            "prerelease": false
        })
        .to_string();
        mock.add_response("curl.exe", CmdOutput::ok(payload));

        let info = check_for_update(&mock, "0.1.0", Duration::from_secs(5)).await;
        assert_eq!(info, None, "tampered release page '{html_url}' must drop");
    }
}

#[test]
fn validate_release_url_enforces_length_and_path_traversal_guards() {
    for ok_url in [
        "https://github.com/SecretLUL/WinMedic/releases/latest",
        "https://github.com/SecretLUL/WinMedic/releases?tab=tags#v0.2.0",
    ] {
        assert!(
            validate_release_url(ok_url).is_ok(),
            "expected valid URL '{ok_url}'"
        );
    }

    let overlong = format!(
        "https://github.com/SecretLUL/WinMedic/releases/tag/{}",
        "x".repeat(2100)
    );
    let bad_urls = [
        "",
        "   ",
        overlong.as_str(),
        "https://github.com/SecretLUL/WinMedic/releases?query=v0.2.0&arch=x64",
        "https://github.com/SecretLUL/WinMedic/releases/../../evil",
        "https://github.com/SecretLUL/WinMedic/releases/tag/v0.2.0/.",
        "https://github.com/SecretLUL/WinMedic/releases/%2e%2e/evil",
        r"https://github.com/SecretLUL\..\..\evil",
        "file:///C:/Users/TestUser/report.html",
    ];
    for url in bad_urls {
        assert!(
            validate_release_url(url).is_err(),
            "unsafe URL must be rejected: '{url}'"
        );
    }
}
