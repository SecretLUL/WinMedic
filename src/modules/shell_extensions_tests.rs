use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output, decode_output_in};
use crate::utils::event_xml::parse_events;
use crate::utils::test_tmp::TempDir;
use std::sync::Arc;

fn reg_for(mock: &MockCommandRunner) -> SafeRegistry {
    SafeRegistry::via_runner(Arc::new(mock.clone()))
}

// Captured on a German Windows 11; see tests/fixtures/README.md.
const APP_ERRORS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");
const CLSID_SEARCH: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_clsid_find_dll_de.bin");
const BLOCKED: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_shell_ext_blocked.bin");
const VERSION_INFO: &[u8] =
    include_bytes!("../../tests/fixtures/console/powershell_version_info.bin");

const VISSHE: &str = r"C:\Program Files\Microsoft Office\root\Office16\VISSHE.DLL";

fn visshe_issue_id() -> String {
    ShellExtCrash {
        module_path: VISSHE.to_string(),
        crashes: 2,
        versions: vec![],
    }
    .issue_id()
}

fn app_errors() -> String {
    decode_output_in(APP_ERRORS, CodePage::Ansi)
}

/// The captured crashes with the Snipping Tool's turned into Explorer
/// crashing in the Visio shell extension.
fn explorer_crashing() -> String {
    app_errors()
        .replace(
            "<Data Name='AppName'>SnippingTool.exe<",
            "<Data Name='AppName'>explorer.exe<",
        )
        .replace(r"C:\WINDOWS\System32\ucrtbase.dll", VISSHE)
        .replace(UCRTBASE_VERSION, VISSHE_VERSION)
}

/// The version of ucrtbase.dll in the captured crashes.
const UCRTBASE_VERSION: &str = "<Data Name='ModuleVersion'>10.0.26100.9444<";
/// The version of VISSHE.DLL that [`VERSION_INFO`] was captured from.
const VISSHE_VERSION: &str = "<Data Name='ModuleVersion'>16.0.20527.20016<";

#[test]
fn crashes_of_other_programs_are_not_counted() {
    let events = parse_events(&app_errors());
    assert!(events.len() >= 10);
    assert!(shell_extension_crashes(&events, r"C:\WINDOWS").is_empty());
}

#[test]
fn explorer_crashing_in_a_program_s_module_is_found() {
    let crashes = shell_extension_crashes(&parse_events(&explorer_crashing()), r"C:\Windows");
    assert_eq!(crashes.len(), 1, "{crashes:?}");
    assert_eq!(crashes[0].module_path, VISSHE);
    assert!(crashes[0].crashes >= MIN_CRASHES);
    assert!(
        crashes[0]
            .issue_id()
            .starts_with("crash_shellext_visshe_dll_"),
        "{}",
        crashes[0].issue_id()
    );
}

#[test]
fn two_apps_with_same_dll_name_get_distinct_issue_ids() {
    let a = ShellExtCrash {
        module_path: r"C:\Program Files\AppA\ShellExt.dll".to_string(),
        crashes: 2,
        versions: vec!["1.0.0.0".to_string(); 2],
    };
    let b = ShellExtCrash {
        module_path: r"C:\Program Files\AppB\ShellExt.dll".to_string(),
        crashes: 2,
        versions: vec!["1.0.0.0".to_string(); 2],
    };
    assert_ne!(a.issue_id(), b.issue_id());
    assert!(a.issue_id().starts_with("crash_shellext_shellext_dll_"));
    assert!(b.issue_id().starts_with("crash_shellext_shellext_dll_"));
    // Case-insensitive stability for Windows paths.
    let a_lower = ShellExtCrash {
        module_path: r"c:\program files\appa\shellext.dll".to_string(),
        crashes: 2,
        versions: vec![],
    };
    assert_eq!(a.issue_id(), a_lower.issue_id());
}

/// #260. Windows 10, and some Windows 11 PCs, log the event without
/// field names, in two shapes. Constructed; see tests/fixtures/README.md.
#[test]
fn explorer_crashing_is_found_in_events_without_field_names() {
    let events = parse_events(include_str!(
        "../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml"
    ));
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.data("AppName").is_none()));

    let crashes = shell_extension_crashes(&events, r"C:\Windows");
    assert_eq!(crashes.len(), 1, "{crashes:?}");
    assert_eq!(crashes[0].module_path, VISSHE);
    assert_eq!(crashes[0].crashes, 2, "one of each shape");
}

#[test]
fn explorer_crashing_inside_windows_is_not_an_extension() {
    let inside = app_errors().replace(
        "<Data Name='AppName'>SnippingTool.exe<",
        "<Data Name='AppName'>explorer.exe<",
    );
    assert!(shell_extension_crashes(&parse_events(&inside), r"C:\Windows").is_empty());
}

#[test]
fn the_program_is_named_from_its_version_resource() {
    assert_eq!(
        program_name(&decode_output(VERSION_INFO)).as_deref(),
        Some("Microsoft Office (Microsoft Corporation)")
    );
    assert_eq!(program_name("7-Zip|7-Zip").as_deref(), Some("7-Zip"));
    assert_eq!(program_name("|").as_deref(), None);
    assert_eq!(program_name("").as_deref(), None);

    assert_eq!(
        file_version(&decode_output(VERSION_INFO)).as_deref(),
        Some("16.0.20527.20016")
    );
    assert_eq!(
        file_version("7-Zip|7-Zip").as_deref(),
        None,
        "the old output"
    );
    assert_eq!(file_version("A|B|0.0.0.0").as_deref(), None);
    assert_eq!(file_version("A|B|...").as_deref(), None);
}

/// #273. The first advice is to update the program. The crashes of the
/// version before stay in the log for 30 days and are not the new one's.
#[tokio::test]
async fn an_add_on_updated_since_its_crashes_is_not_reported_or_blocked() {
    // Crashes in the version the file has now: reported.
    let mock = scan_mock(decode_output(BLOCKED));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1);

    // The same crashes in an older version of the file.
    let old = explorer_crashing().replace(VISSHE_VERSION, UCRTBASE_VERSION);
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(old.clone()));
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert!(issues.is_empty(), "{issues:?}");

    // Even when `block()` is invoked from a stale saved scan after the DLL was
    // updated, it re-checks the installed file version and refuses to block.
    let tmp = TempDir::new("shellext_updated_block");
    let err = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        Some(tmp.path()),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("updated since those crashes") && err.contains("nothing was changed"),
        "{err}"
    );
    assert!(!mock.executed().iter().any(|c| c.starts_with("reg.exe add")));

    // The file's version cannot be read: the crashes stand.
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(old));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1);
}

/// #273. Another program's DLL of the same name is not this add-on, including
/// under non-ASCII Unicode paths.
#[test]
fn an_add_on_is_matched_by_its_whole_path_including_unicode() {
    let registered = |data: &str, target: &str| {
        let keys = registry::parse_reg_query(&format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\CLSID\\{{11111111-2222-3333-4444-555555555555}}\\InprocServer32\r\n    (Default)    REG_SZ    {data}\r\n\r\n"
        ));
        !clsids_of(&keys, target).is_empty()
    };

    assert!(registered(
        r"C:\Program Files\Foo\ShellExt.dll",
        r"C:\Program Files\Foo\ShellExt.dll"
    ));
    assert!(registered(
        r#""c:\program files\foo\SHELLEXT.DLL""#,
        r"C:\Program Files\Foo\ShellExt.dll"
    ));
    assert!(
        !registered(
            r"C:\Program Files\Windows Defender\shellext.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "the same name in another folder"
    );

    // Non-ASCII paths must use exact Unicode matching, never filename-only fallback.
    assert!(registered(
        r"C:\Users\Jürgen\AppA\ShellExt.dll",
        r"C:\Users\jürgen\appa\shellext.dll"
    ));
    assert!(
        !registered(
            r"C:\Users\Jürgen\AppB\ShellExt.dll",
            r"C:\Users\Jürgen\AppA\ShellExt.dll"
        ),
        "non-ASCII path in another folder must NOT match by filename alone"
    );

    // With a machine-wide variable, as REG_EXPAND_SZ values hold it.
    let windows = crate::utils::cmd::windows_root();
    let keys = registry::parse_reg_query(
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\CLSID\\{11111111-2222-3333-4444-555555555555}\\InprocServer32\r\n    (Default)    REG_EXPAND_SZ    %SystemRoot%\\Foo\\ShellExt.dll\r\n\r\n",
    );
    assert_eq!(
        clsids_of(&keys, &format!(r"{}\Foo\ShellExt.dll", windows.display())).len(),
        1
    );
    assert!(clsids_of(&keys, r"D:\Other\Foo\ShellExt.dll").is_empty());

    // Per-user env vars are NOT expanded using the elevated admin's environment.
    assert!(!registered(
        r"%LOCALAPPDATA%\AppB\ShellExt.dll",
        r"C:\Program Files\Foo\ShellExt.dll"
    ));

    // Bare InprocServer32 filenames (e.g. Windows COM `combase.dll`, `mscoree.dll`)
    // and bare `ModulePath` values must NOT match by filename alone.
    assert!(!registered(
        "ShellExt.dll",
        r"C:\Program Files\Foo\ShellExt.dll"
    ));
    assert!(!registered(
        "combase.dll",
        r"C:\Program Files\App\combase.dll"
    ));
    assert!(!registered(
        r"C:\Windows\System32\shell32.dll",
        "shell32.dll"
    ));
    // Per-user env var with no subfolder must NOT degrade to filename-only match.
    assert!(!registered(
        r"%USERPROFILE%\ShellExt.dll",
        r"C:\Program Files\Other\ShellExt.dll"
    ));
    assert!(registered(
        r"%USERPROFILE%\AppA\ShellExt.dll",
        r"C:\Users\Alice\AppA\ShellExt.dll"
    ));
    // Code-page-mangled `?` path uses bounded segment-wise matching for
    // non-ASCII characters and NEVER degrades to bare-filename matching.
    assert!(registered(
        r"C:\Program Files\F?o\ShellExt.dll",
        r"C:\Program Files\Föo\ShellExt.dll"
    ));
    assert!(registered(
        r"C:\Users\Łukasz\AppA\ShellExt.dll",
        r"C:\Users\?ukasz\AppA\ShellExt.dll"
    ));
    assert!(
        !registered(
            r"C:\Program Files\F?o\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "`?` only represents non-ASCII characters, never ASCII letters"
    );
    assert!(
        !registered(
            r"C:\Users\Łukasz\AppB\ShellExt.dll",
            r"C:\Users\?ukasz\AppA\ShellExt.dll"
        ),
        "mangled `?` path must NOT match a different folder"
    );
    assert!(
        !registered(
            r"C:\Windows\System32\ShellExt.dll",
            r"C:\Users\?ukasz\AppA\ShellExt.dll"
        ),
        "mangled `?` path must NEVER match System32"
    );
    assert!(
        !registered(
            r"C:\Program Files\OtherApp\ShellExt.dll",
            r"C:\Users\?ukasz\AppA\ShellExt.dll"
        ),
        "mangled `?` path must NEVER match an unrelated directory"
    );

    // Verbatim `\\?\` / `\\?\UNC\` registered paths normalize cleanly and must
    // NOT trigger `?` fallback to bare-filename matching.
    assert!(registered(
        r"\\?\C:\Program Files\Foo\ShellExt.dll",
        r"C:\Program Files\Foo\ShellExt.dll"
    ));
    assert!(
        !registered(
            r"\\?\C:\Program Files\OtherApp\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "verbatim prefix must NOT trigger filename-only match across directories"
    );
    assert!(
        !registered(
            r"\\?\C:\Windows\System32\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "verbatim System32 registration must NEVER match a 3rd-party DLL"
    );
    assert!(
        !registered(
            r"\\?\UNC\server\share\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "verbatim UNC registration must NOT match a local DLL"
    );
    assert!(
        !registered(
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Foo\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll"
        ),
        "volume-GUID verbatim path must NOT trigger wildcard matching"
    );

    // Bare `ModulePath` in Event 1000 must be ignored by `shell_extension_crashes`.
    let bare_xml = explorer_crashing().replace(VISSHE, "shell32.dll");
    let bare_events = parse_events(&bare_xml);
    assert!(
        shell_extension_crashes(&bare_events, r"C:\Windows").is_empty(),
        "bare ModulePath must never be reported as a third-party shell extension"
    );
}

#[test]
fn clsids_from_pairs_matches_unicode_and_dedups_after_sorting() {
    let pairs = vec![
        (
            "{BBBBBBBB-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Jürgen\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{AAAAAAAA-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Jürgen\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{bbbbbbbb-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Jürgen\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{CCCCCCCC-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Jürgen\AppB\ShellExt.dll".to_string(),
        ),
    ];
    let found = clsids_from_pairs(&pairs, r"C:\Users\Jürgen\AppA\ShellExt.dll");
    assert_eq!(
        found,
        [
            "{AAAAAAAA-0000-0000-0000-000000000000}",
            "{BBBBBBBB-0000-0000-0000-000000000000}",
        ]
    );
}

#[test]
fn clsids_from_pairs_never_blocks_unrelated_or_ambiguous_mangled_or_verbatim_entries() {
    // 1. Clean ASCII crashing DLL with an unrelated verbatim `\\?\C:\...` CLSID
    // and an unrelated System32 CLSID sharing the same DLL name.
    let entries = vec![
        (
            "{11111111-0000-0000-0000-000000000000}".to_string(),
            r"\\?\C:\Program Files\Foo\ShellExt.dll".to_string(),
        ),
        (
            "{22222222-0000-0000-0000-000000000000}".to_string(),
            r"\\?\C:\Program Files\Unrelated\ShellExt.dll".to_string(),
        ),
        (
            "{33333333-0000-0000-0000-000000000000}".to_string(),
            r"\\?\C:\Windows\System32\ShellExt.dll".to_string(),
        ),
    ];
    assert_eq!(
        clsids_from_pairs(&entries, r"C:\Program Files\Foo\ShellExt.dll"),
        ["{11111111-0000-0000-0000-000000000000}"]
    );

    // 2. Non-ASCII `?`-mangled path from wevtutil matches only the unique DLL
    // in the same directory structure, never System32 or another directory.
    let non_ascii_entries = vec![
        (
            "{AAAAAAAA-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Łukasz\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{BBBBBBBB-0000-0000-0000-000000000000}".to_string(),
            r"\\?\C:\Users\Łukasz\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{CCCCCCCC-0000-0000-0000-000000000000}".to_string(),
            r"C:\Windows\System32\ShellExt.dll".to_string(),
        ),
        (
            "{DDDDDDDD-0000-0000-0000-000000000000}".to_string(),
            r"C:\Program Files\Other\ShellExt.dll".to_string(),
        ),
    ];
    assert_eq!(
        clsids_from_pairs(&non_ascii_entries, r"C:\Users\?ukasz\AppA\ShellExt.dll"),
        [
            "{AAAAAAAA-0000-0000-0000-000000000000}",
            "{BBBBBBBB-0000-0000-0000-000000000000}",
        ]
    );

    // 3. Ambiguous `?`-mangled path matching two distinct non-ASCII directories
    // fails closed instead of blocking both.
    let ambiguous_entries = vec![
        (
            "{AAAAAAAA-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Łukasz\AppA\ShellExt.dll".to_string(),
        ),
        (
            "{BBBBBBBB-0000-0000-0000-000000000000}".to_string(),
            r"C:\Users\Žukasz\AppA\ShellExt.dll".to_string(),
        ),
    ];
    assert!(
        clsids_from_pairs(&ambiguous_entries, r"C:\Users\?ukasz\AppA\ShellExt.dll").is_empty(),
        "ambiguous `?`-mangled match across distinct directories must fail closed"
    );
}

#[test]
fn the_clsids_are_read_from_the_search() {
    let keys = registry::parse_reg_query(&decode_output(CLSID_SEARCH));
    assert_eq!(
        clsids_of(&keys, &VISSHE.to_lowercase()),
        [
            "{506F4668-F13E-4AA1-BB04-B43203AB3CC0}",
            "{A394DCA9-3727-11D4-BD85-00C04F6B93A4}",
            "{D66DC78C-4F61-447F-942B-3FB6980118CF}"
        ]
    );
    assert!(clsids_of(&keys, r"C:\Program Files\Other\other.dll").is_empty());
    assert!(
        clsids_of(&keys, r"C:\Program Files\Other\VISSHE.DLL").is_empty(),
        "the same name in another folder"
    );
}

/// Explorer crashing in the Visio extension, registered as captured,
/// and the Blocked key answering `blocked`.
fn scan_mock(blocked: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response(
        r"query HKLM\SOFTWARE\Classes\CLSID",
        CmdOutput::ok(decode_output(CLSID_SEARCH)),
    );
    mock.add_response(
        r"query HKCU\Software\Classes\CLSID",
        CmdOutput::with_output(
            1,
            "Suchvorgang abgeschlossen: 0 übereinstimmende Zeichenfolge(n) gefunden.",
            "",
        ),
    );
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft",
        CmdOutput::ok(blocked),
    );
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));
    mock
}

/// [`scan_mock`] with the captured Blocked key, which answers
/// `blocked_after` once a value was added.
fn block_mock(blocked_after: String) -> MockCommandRunner {
    let mock = scan_mock(decode_output(BLOCKED));
    mock.add_response_after("reg.exe add", "Blocked", CmdOutput::ok(blocked_after));
    mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock
}

/// The captured Blocked key with these CLSIDs added.
fn blocked_with(clsids: &[&str]) -> String {
    let mut text = decode_output(BLOCKED).trim_end().to_string();
    for clsid in clsids {
        text.push_str(&format!(
            "\r\n    {clsid}    REG_SZ    Blocked by WinMedic: VISSHE.DLL"
        ));
    }
    text + "\r\n\r\n"
}

#[tokio::test]
async fn registered_clsids_sorts_and_dedups_across_hklm_and_hkcu() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        r"query HKLM\SOFTWARE\Classes\CLSID",
        CmdOutput::ok(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\CLSID\\{BBBBBBBB-0000-0000-0000-000000000000}\\InprocServer32\r\n    (Default)    REG_SZ    C:\\Program Files\\Foo\\ShellExt.dll\r\n\r\n\
             HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\CLSID\\{AAAAAAAA-0000-0000-0000-000000000000}\\InprocServer32\r\n    (Default)    REG_SZ    C:\\Program Files\\Foo\\ShellExt.dll\r\n\r\n",
        ),
    );
    mock.add_response(
        r"query HKCU\Software\Classes\CLSID",
        CmdOutput::ok(
            "HKEY_CURRENT_USER\\Software\\Classes\\CLSID\\{bbbbbbbb-0000-0000-0000-000000000000}\\InprocServer32\r\n    (Default)    REG_SZ    C:\\Program Files\\Foo\\ShellExt.dll\r\n\r\n",
        ),
    );
    let clsids = registered_clsids(&reg_for(&mock), r"C:\Program Files\Foo\ShellExt.dll")
        .await
        .unwrap();
    assert_eq!(
        clsids,
        [
            "{AAAAAAAA-0000-0000-0000-000000000000}",
            "{BBBBBBBB-0000-0000-0000-000000000000}",
        ]
    );
}

#[tokio::test]
async fn access_denied_clsid_query_returns_error_instead_of_suppressing_finding() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response(
        r"\Classes\CLSID",
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));
    assert!(registered_clsids(&reg_for(&mock), VISSHE).await.is_err());
    // Because `left_to_block` returns Err (not Ok(empty)), the finding stays visible.
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1);
}

#[tokio::test]
async fn blocking_backs_up_adds_and_reads_back() {
    let backups = TempDir::new("shellext_block");
    let all = [
        "{506F4668-F13E-4AA1-BB04-B43203AB3CC0}",
        "{A394DCA9-3727-11D4-BD85-00C04F6B93A4}",
        "{D66DC78C-4F61-447F-942B-3FB6980118CF}",
    ];
    let mock = block_mock(blocked_with(&all));
    let msg = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        Some(backups.path()),
    )
    .await
    .unwrap();
    assert!(
        msg.contains("Blocked 3 Explorer add-on(s) of VISSHE.DLL"),
        "{msg}"
    );
    let executed = mock.executed();
    let export = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .unwrap();
    let add = executed
        .iter()
        .position(|c| c.starts_with("reg.exe add"))
        .unwrap();
    assert!(export < add, "{executed:?}");
    assert_eq!(
        executed
            .iter()
            .filter(|c| c.starts_with("reg.exe add"))
            .count(),
        3
    );
    // The Epson entry already in the key stays as it is.
    assert!(!executed.iter().any(|c| c.contains("9421DD08")));
}

#[tokio::test]
async fn blocking_skips_backup_when_backup_dir_is_none() {
    let all = [
        "{506F4668-F13E-4AA1-BB04-B43203AB3CC0}",
        "{A394DCA9-3727-11D4-BD85-00C04F6B93A4}",
        "{D66DC78C-4F61-447F-942B-3FB6980118CF}",
    ];
    let mock = block_mock(blocked_with(&all));
    let msg = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        None,
    )
    .await
    .unwrap();
    assert!(msg.contains("Blocked 3 Explorer add-on(s)"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe export")),
        "auto_backup_registry=false must skip reg export"
    );
}

#[tokio::test]
async fn a_value_that_is_not_there_afterwards_is_a_failure() {
    let backups = TempDir::new("shellext_missing");
    let mock = block_mock(blocked_with(&["{506F4668-F13E-4AA1-BB04-B43203AB3CC0}"]));
    let err = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        Some(backups.path()),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("{A394DCA9-3727-11D4-BD85-00C04F6B93A4}"),
        "{err}"
    );
}

const ALL_VISSHE: [&str; 3] = [
    "{506F4668-F13E-4AA1-BB04-B43203AB3CC0}",
    "{A394DCA9-3727-11D4-BD85-00C04F6B93A4}",
    "{D66DC78C-4F61-447F-942B-3FB6980118CF}",
];

#[tokio::test]
async fn a_blocked_add_on_is_not_reported_again() {
    let backups = TempDir::new("shellext_blocked_again");
    let id = visshe_issue_id();
    let mock = block_mock(blocked_with(&ALL_VISSHE));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1, "only the Epson add-on is blocked yet");

    block(
        &mock,
        &reg_for(&mock),
        &id,
        r"C:\Windows",
        Some(backups.path()),
    )
    .await
    .unwrap();
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert!(!issues.iter().any(|i| i.id == id), "{issues:?}");

    let err = block(
        &mock,
        &reg_for(&mock),
        &id,
        r"C:\Windows",
        Some(backups.path()),
    )
    .await
    .unwrap_err();
    assert!(err.contains("nothing was changed"), "{err}");
    assert_eq!(
        mock.executed()
            .iter()
            .filter(|c| c.starts_with("reg.exe add"))
            .count(),
        3,
        "the second repair added nothing"
    );
}

#[tokio::test]
async fn an_add_on_blocked_in_part_is_still_reported() {
    let mock = scan_mock(blocked_with(&ALL_VISSHE[..1]));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].id, visshe_issue_id());
}

#[tokio::test]
async fn an_add_on_that_is_no_longer_registered_is_not_reported() {
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response(
        r"\Classes\CLSID",
        CmdOutput::with_output(
            1,
            "Suchvorgang abgeschlossen: 0 übereinstimmende Zeichenfolge(n) gefunden.",
            "",
        ),
    );
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert!(issues.is_empty(), "{issues:?}");
}

#[tokio::test]
async fn the_finding_names_the_program_marks_manual_steps_and_reflects_backup_config() {
    // The registry is not answered, as when reg times out: the crashes
    // still stand.
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].title,
        "Explorer keeps crashing in VISSHE.DLL, an add-on of Microsoft Office (Microsoft Corporation)"
    );
    assert_eq!(issues[0].risk_score, RiskScore::Medium);
    assert_eq!(issues[0].pace, Some(RepairPace::Quick));
    assert!(!issues[0].is_selected);
    assert!(issues[0].fix_steps[0].starts_with(BY_HAND));
    assert!(!issues[0].fix_steps[1].starts_with(BY_HAND));
    assert!(issues[0].fix_steps[1].contains("registry backup"));
    assert!(issues[0].fix_steps[2].starts_with(BY_HAND));

    let issues_no_backup = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        false,
    )
    .await
    .unwrap();
    assert!(!issues_no_backup[0].fix_steps[1].contains("registry backup"));

    let query = mock
        .executed()
        .into_iter()
        .find(|c| c.starts_with("wevtutil.exe"))
        .unwrap();
    assert!(query.starts_with("wevtutil.exe qe Application"), "{query}");

    // Without a version resource the folder names it.
    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response("VersionInfo", CmdOutput::failed(1, "not found"));
    let issues = findings(
        &mock,
        &reg_for(&mock),
        "crash_analysis",
        r"C:\Windows",
        true,
    )
    .await
    .unwrap();
    assert!(
        issues[0].title.ends_with("an add-on of Office16"),
        "{}",
        issues[0].title
    );
}

#[tokio::test]
async fn the_version_script_parses() {
    let script = version_info_script(r"C:\A'B\x.dll");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}

#[tokio::test]
async fn first_blocked_addon_when_blocked_key_is_absent_anchors_record_and_restores() {
    use crate::safety::reg_backup::{BackupIntegrityStatus, BackupKind, RegBackupManager};

    let backups = TempDir::new("shellext_absent_key_block");
    let long_key = BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    let after_add = format!(
        "\r\n{long_key}\r\n    {}    REG_SZ    {BLOCKED_BY_WINMEDIC}VISSHE.DLL\r\n    {}    REG_SZ    {BLOCKED_BY_WINMEDIC}VISSHE.DLL\r\n    {}    REG_SZ    {BLOCKED_BY_WINMEDIC}VISSHE.DLL\r\n\r\n",
        ALL_VISSHE[0], ALL_VISSHE[1], ALL_VISSHE[2]
    );

    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response(
        r"query HKLM\SOFTWARE\Classes\CLSID",
        CmdOutput::ok(decode_output(CLSID_SEARCH)),
    );
    mock.add_response(
        r"query HKCU\Software\Classes\CLSID",
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key.",
        ),
    );
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft",
        CmdOutput::failed(
            1,
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
    );
    mock.add_response_after("reg.exe add", "Blocked", CmdOutput::ok(after_add.clone()));
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));

    let res = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        Some(backups.path()),
    )
    .await;
    assert!(res.is_ok(), "{res:?}");
    let executed = mock.executed();
    assert!(
        !executed.iter().any(|c| c.starts_with("reg.exe export")),
        "absent Blocked key should not invoke reg export: {executed:?}"
    );
    assert_eq!(
        executed
            .iter()
            .filter(|c| c.starts_with("reg.exe add"))
            .count(),
        3
    );

    let mgr = RegBackupManager::with_dir(backups.path().to_path_buf());
    let listed = mgr.list_backups();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].kind, BackupKind::AbsentRegistryKey);
    assert_eq!(listed[0].key_path, BLOCKED_KEY);
    let inspected = mgr.inspect_backups().unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(
        inspected[0].integrity_status,
        BackupIntegrityStatus::Verified
    );

    // 1. Restore when only WinMedic's 3 CLSIDs remain -> deletes all 3 values + empty Blocked key.
    let empty_runner = MockCommandRunner::new();
    empty_runner.add_response("reg.exe query", CmdOutput::ok(after_add.clone()));
    empty_runner.add_response_after(
        "reg.exe delete",
        "reg.exe query",
        CmdOutput::ok(format!("\r\n{long_key}\r\n\r\n")),
    );
    empty_runner.add_response("reg.exe delete", CmdOutput::ok(""));
    mgr.restore_backup_with(&empty_runner, &listed[0].id)
        .await
        .unwrap();
    let empty_deletes: Vec<String> = empty_runner
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("reg.exe delete"))
        .collect();
    assert_eq!(
        empty_deletes,
        vec![
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[0]),
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[1]),
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[2]),
            format!("reg.exe delete {BLOCKED_KEY} /f"),
        ]
    );

    // 2. Restore when an unrelated admin CLSID was added afterwards -> keeps key & admin value.
    let with_foreign = format!(
        "{}    {{9421DD08-935F-4701-A9CA-22DF90AC4EA6}}    REG_SZ    \r\n\r\n",
        after_add.trim_end()
    );
    let foreign_only = format!(
        "\r\n{long_key}\r\n    {{9421DD08-935F-4701-A9CA-22DF90AC4EA6}}    REG_SZ    \r\n\r\n"
    );
    let foreign_runner = MockCommandRunner::new();
    foreign_runner.add_response("reg.exe query", CmdOutput::ok(with_foreign));
    foreign_runner.add_response_after(
        "reg.exe delete",
        "reg.exe query",
        CmdOutput::ok(foreign_only),
    );
    foreign_runner.add_response("reg.exe delete", CmdOutput::ok(""));
    mgr.restore_backup_with(&foreign_runner, &listed[0].id)
        .await
        .unwrap();
    let foreign_deletes: Vec<String> = foreign_runner
        .executed()
        .into_iter()
        .filter(|c| c.starts_with("reg.exe delete"))
        .collect();
    assert_eq!(
        foreign_deletes,
        vec![
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[0]),
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[1]),
            format!("reg.exe delete {BLOCKED_KEY} /v {} /f", ALL_VISSHE[2]),
        ]
    );
}

#[tokio::test]
async fn first_blocked_addon_aborts_before_reg_add_when_absent_key_backup_fails() {
    let tmp = TempDir::new("shellext_absent_backup_fail");
    let bad_backup_dir = tmp.path().join("not_a_dir");
    std::fs::write(&bad_backup_dir, b"blocker").unwrap();

    let mock = MockCommandRunner::new();
    mock.add_response("wevtutil.exe", CmdOutput::ok(explorer_crashing()));
    mock.add_response(
        r"query HKLM\SOFTWARE\Classes\CLSID",
        CmdOutput::ok(decode_output(CLSID_SEARCH)),
    );
    mock.add_response(
        r"query HKCU\Software\Classes\CLSID",
        CmdOutput::failed(
            1,
            "ERROR: The system was unable to find the specified registry key.",
        ),
    );
    mock.add_response(
        "reg.exe query HKLM\\SOFTWARE\\Microsoft",
        CmdOutput::failed(
            1,
            "ERROR: The system was unable to find the specified registry key.",
        ),
    );
    mock.add_response("VersionInfo", CmdOutput::ok(decode_output(VERSION_INFO)));

    let err = block(
        &mock,
        &reg_for(&mock),
        &visshe_issue_id(),
        r"C:\Windows",
        Some(&bad_backup_dir),
    )
    .await
    .unwrap_err();
    assert!(!err.is_empty());
    assert!(
        !mock.executed().iter().any(|c| c.starts_with("reg.exe add")),
        "reg.exe add must not run when absent-key backup fails"
    );
}
