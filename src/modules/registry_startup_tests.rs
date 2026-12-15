use super::*;
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

/// `reg query` of the HKLM Run key on a German Windows 11, as captured.
fn real_run_key() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/reg_query_run_hklm.bin"
    ))
}

/// The same key with one more value, whose program is gone.
fn run_key_with(name: &str) -> String {
    format!(
        "{}\r\n    {name}    REG_SZ    \"C:\\WinMedic-no-such-dir\\tool.exe\" --tray\r\n",
        real_run_key().trim_end()
    )
}

/// The same key with these values added, each `(name, data)` as REG_SZ.
fn run_key_plus(values: &[(&str, &str)]) -> String {
    let mut text = real_run_key().trim_end().to_string();
    for (name, data) in values {
        text.push_str(&format!("\r\n    {name}    REG_SZ    {data}"));
    }
    text + "\r\n"
}

/// What `GetDriveTypeW` reports for the other kinds of drive.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_REMOTE: u32 = 4;

/// The drives the tests' PC has, whatever the machine running them has:
/// C: is its disk, E: a USB stick, Z: a mapped share, and no other
/// letter is in use.
fn drives(letter: char) -> u32 {
    match letter {
        'C' => DRIVE_FIXED,
        'E' => DRIVE_REMOVABLE,
        'Z' => DRIVE_REMOTE,
        _ => DRIVE_NO_ROOT_DIR,
    }
}

fn module(mock: &MockCommandRunner) -> RegistryStartupModule {
    let config = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    RegistryStartupModule::with_runner(config, Arc::new(mock.clone()))
        .with_drive_type(Arc::new(drives))
}

#[tokio::test]
async fn an_entry_whose_program_is_gone_is_found() {
    let mock = MockCommandRunner::new();
    mock.add_response("HKLM", CmdOutput::ok(run_key_with("My_Old Tool")));
    mock.add_response("HKCU", CmdOutput::with_output(1, "", "not found"));
    let issues = module(&mock).scan(None).await.unwrap();

    let expected_id = issue_id(RUN_KEYS[1].1, "My_Old Tool");
    let issue = issues
        .iter()
        .find(|i| i.id == expected_id)
        .expect("the program is gone");
    assert!(issue.title.contains("'My_Old Tool'"));
    assert_eq!(issue.benefit, Some(RepairBenefit::Leftovers));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    // auto_backup_registry is false in `module(&mock)`, so fix_steps must not
    // claim a registry snapshot will be taken.
    assert!(!issue.fix_steps.iter().any(|s| s.contains("snapshot")));
    assert!(
        !issues.iter().any(|i| i.id.contains("securityhealth")),
        "%windir% is not an absolute path to judge"
    );
}

#[tokio::test]
async fn colliding_slugs_get_distinct_issue_ids_and_backup_step_follows_config() {
    let mock = MockCommandRunner::new();
    // Standalone Run key with only synthetic entries so the count does not
    // depend on host-installed software referenced by the captured fixture.
    let synthetic_run_key = concat!(
        "\r\n",
        "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n",
        "    My Tool    REG_SZ    C:\\WinMedic-no-such-dir\\a.exe\r\n",
        "    My_Tool    REG_SZ    C:\\WinMedic-no-such-dir\\b.exe\r\n",
    );
    mock.add_response("HKLM", CmdOutput::ok(synthetic_run_key));
    mock.add_response("HKCU", CmdOutput::with_output(1, "", "not found"));

    let config = ModuleConfig {
        auto_backup_registry: true,
        ..ModuleConfig::default()
    };
    let m = RegistryStartupModule::with_runner(config, Arc::new(mock))
        .with_drive_type(Arc::new(drives));
    let issues = m.scan(None).await.unwrap();
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert_ne!(issues[0].id, issues[1].id);
    assert!(
        issues[0]
            .fix_steps
            .iter()
            .any(|s| s.contains("registry snapshot"))
    );
    assert!(issues[0].recommended_fix.contains(".reg backup"));
}

#[tokio::test]
async fn unreadable_run_key_is_reported_in_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "HKLM",
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    mock.add_response("HKCU", CmdOutput::with_output(1, "", "not found"));
    let m = module(&mock);
    let issues = m.scan(None).await.unwrap();
    assert!(issues.is_empty());
    assert_eq!(m.not_checked().len(), 1);
    assert!(m.not_checked()[0].contains("HKLM"));
}

#[tokio::test]
async fn backup_enabled_exports_via_runner_to_backup_dir_before_delete() {
    let tmp = TempDir::new("reg_startup_backup_ok");
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(run_key_with("OldApp")));
    mock.add_written_file(
        "reg.exe export",
        2,
        b"Windows Registry Editor Version 5.00\r\n",
    );
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response_after(
        "reg.exe delete",
        "reg.exe query",
        CmdOutput::ok(real_run_key()),
    );

    let config = ModuleConfig {
        auto_backup_registry: true,
        ..ModuleConfig::default()
    };
    let m = RegistryStartupModule::with_runner(config, Arc::new(mock.clone()))
        .with_drive_type(Arc::new(drives))
        .with_backup_dir(tmp.path().to_path_buf());
    let id = issue_id(RUN_KEYS[1].1, "OldApp");
    let msg = m.fix(&id, None).await.unwrap();
    assert!(msg.contains("'OldApp'"), "{msg}");

    let exec = mock.executed();
    let export_pos = exec
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .expect("reg.exe export must run via CommandRunner");
    let delete_pos = exec
        .iter()
        .position(|c| c.starts_with("reg.exe delete"))
        .expect("reg.exe delete must run");
    assert!(
        export_pos < delete_pos,
        "export must precede delete: {exec:?}"
    );
    let backups = RegBackupManager::with_dir(tmp.path().to_path_buf()).list_backups();
    assert_eq!(backups.len(), 1);
}

#[tokio::test]
async fn backup_failure_fails_closed_without_deleting() {
    let tmp = TempDir::new("reg_startup_backup_fail");
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(run_key_with("OldApp")));
    mock.add_response(
        "reg.exe export",
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));

    let config = ModuleConfig {
        auto_backup_registry: true,
        ..ModuleConfig::default()
    };
    let m = RegistryStartupModule::with_runner(config, Arc::new(mock.clone()))
        .with_drive_type(Arc::new(drives))
        .with_backup_dir(tmp.path().to_path_buf());
    let id = issue_id(RUN_KEYS[1].1, "OldApp");
    let err = m.fix(&id, None).await.unwrap_err();
    assert!(
        err.starts_with("Aborted:") && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe delete")),
        "delete must never run when backup fails: {:?}",
        mock.executed()
    );
}

// Elevated, WinMedic does not see the drives the user mapped; a USB disk
// may be unplugged, a share may not answer. None of them proves that a
// program is gone. None of these paths exists on any machine, so each
// was a finding before.
#[tokio::test]
async fn only_a_program_missing_from_a_fixed_drive_is_judged() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "HKLM",
        CmdOutput::ok(run_key_plus(&[
            (
                "Mapped Tool",
                r#""Z:\WinMedic-no-such-dir\tool.exe" --tray"#,
            ),
            ("Stick Tool", r"E:\WinMedic-no-such-dir\tool.exe"),
            ("Unplugged Disk", r"Y:\WinMedic-no-such-dir\tool.exe /min"),
            ("Share Tool", r#""\\winmedic.invalid\share\tool.exe""#),
            ("Verbatim Share", r"\\?\UNC\winmedic.invalid\share\tool.exe"),
            ("Verbatim Gone", r"\\?\C:\WinMedic-no-such-dir\tool.exe"),
            ("Lower Case Gone", r"c:\WinMedic-no-such-dir\tool.exe"),
        ])),
    );
    mock.add_response("HKCU", CmdOutput::with_output(1, "", "not found"));
    let issues = module(&mock).scan(None).await.unwrap();
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();

    for left_alone in [
        "Mapped Tool",
        "Stick Tool",
        "Unplugged Disk",
        "Share Tool",
        "Verbatim Share",
    ] {
        let id = issue_id(RUN_KEYS[1].1, left_alone);
        assert!(!ids.contains(&id.as_str()), "{left_alone}: {ids:?}");
    }
    // On the fixed drive a missing file still is one.
    assert!(
        ids.contains(&issue_id(RUN_KEYS[1].1, "Verbatim Gone").as_str()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&issue_id(RUN_KEYS[1].1, "Lower Case Gone").as_str()),
        "{ids:?}"
    );
}

#[tokio::test]
async fn the_repair_leaves_an_entry_on_a_mapped_drive_alone() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(run_key_plus(&[(
            "Mapped Tool",
            r#""Z:\WinMedic-no-such-dir\tool.exe" --tray"#,
        )])),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    let _ = module(&mock)
        .fix(&issue_id(RUN_KEYS[1].1, "Mapped Tool"), None)
        .await;
    assert!(
        !mock.executed().iter().any(|c| c.contains("delete")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn the_repair_deletes_the_value_by_its_real_name() {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(run_key_with("My_Old Tool")));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response_after(
        "reg.exe delete",
        "reg.exe query",
        CmdOutput::ok(real_run_key()),
    );

    let msg = module(&mock)
        .fix(&issue_id(RUN_KEYS[1].1, "My_Old Tool"), None)
        .await
        .unwrap();
    assert!(msg.contains("'My_Old Tool'"), "{msg}");
    assert!(
        mock.executed().contains(
            &r"reg.exe delete HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v My_Old Tool /f"
                .to_string()
        )
    );
}

#[tokio::test]
async fn a_refused_delete_is_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(run_key_with("Tool")));
    mock.add_response(
        "reg.exe delete",
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
    );
    let err = module(&mock)
        .fix(&issue_id(RUN_KEYS[1].1, "Tool"), None)
        .await
        .unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");
}

#[tokio::test]
async fn a_value_that_stays_is_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(run_key_with("Tool")));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    let err = module(&mock)
        .fix(&issue_id(RUN_KEYS[1].1, "Tool"), None)
        .await
        .unwrap_err();
    assert!(err.contains("still in"), "{err}");
}

#[tokio::test]
async fn an_entry_that_is_gone_already_is_not_deleted_again() {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(real_run_key()));
    let msg = module(&mock)
        .fix(&issue_id(RUN_KEYS[1].1, "Tool"), None)
        .await
        .unwrap();
    assert!(msg.contains("already gone"), "{msg}");
    assert!(!mock.executed().iter().any(|c| c.contains("delete")));
}

#[test]
fn the_default_value_is_never_judged() {
    for name in ["(Standard)", ""] {
        let value = RegValue {
            name: name.to_string(),
            kind: "REG_SZ".to_string(),
            data: r"C:\WinMedic-no-such-dir\tool.exe".to_string(),
        };
        assert_eq!(missing_target(&value, &drives), None);
    }
}

#[test]
fn mid_path_env_vars_and_extensionless_scripts_are_not_false_positives() {
    let fixed = |_: char| DRIVE_FIXED;
    let value = |data: String| RegValue {
        name: "Entry".to_string(),
        kind: "REG_SZ".to_string(),
        data,
    };

    // Mid-path unexpanded variable after a fixed drive root must not be flagged.
    assert_eq!(
        missing_target(
            &value(r"C:\Users\%USERNAME%\AppData\Local\App\tool.exe".to_string()),
            &fixed
        ),
        None
    );
    assert_eq!(
        missing_target(
            &value(r#""C:\Users\%USERNAME%\AppData\Local\App\tool.exe" --tray"#.to_string()),
            &fixed
        ),
        None
    );

    // Extensionless executable paths resolved to .bat, .cmd, .com must not be flagged.
    let tmp = TempDir::new("reg_startup_exts");
    for ext in ["exe", "com", "bat", "cmd"] {
        let stem = tmp.join(format!("launcher_{ext}"));
        std::fs::write(tmp.join(format!("launcher_{ext}.{ext}")), b"").unwrap();
        assert_eq!(
            missing_target(&value(stem.to_string_lossy().into_owned()), &fixed),
            None,
            "extensionless .{ext} should be recognized"
        );
        assert_eq!(
            missing_target(&value(format!("\"{}\" --flag", stem.display())), &fixed),
            None,
            "quoted extensionless .{ext} should be recognized"
        );
    }
}

#[test]
fn unquoted_args_with_illegal_path_chars_do_not_hide_missing_program() {
    let fixed = |_: char| DRIVE_FIXED;
    let value = |data: &str| RegValue {
        name: "Entry".to_string(),
        kind: "REG_SZ".to_string(),
        data: data.to_string(),
    };
    for cmd in [
        r"C:\WinMedic-no-such-dir\app.exe --url=https://example.com/?a=1",
        r"C:\WinMedic-no-such-dir\app.exe /cfg:C:\foo.ini",
        r"C:\WinMedic-no-such-dir\app.exe --filter=*.txt",
        r"C:\WinMedic-no-such-dir\app.exe --pipe=a|b",
    ] {
        assert!(
            missing_target(&value(cmd), &fixed).is_some(),
            "orphaned entry with args must still be detected: {cmd}"
        );
    }
}

/// A runner that has the registry, as the real one does: the Run key
/// under HKLM holds `values`, the one under HKCU nothing.
struct WithRegistry {
    commands: MockCommandRunner,
    values: Vec<RegValue>,
}

#[async_trait::async_trait]
impl CommandRunner for WithRegistry {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.commands.run(program, args, timeout).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.commands
            .run_streaming(program, args, log_tx, timeout)
            .await
    }

    fn registry_string_values(&self, key: &str) -> Option<Result<Vec<RegValue>, String>> {
        Some(Ok(if key.starts_with("HKLM") {
            self.values.clone()
        } else {
            Vec::new()
        }))
    }
}

/// A program under a folder whose name the console code page lacks is
/// there, and its entry stays. `reg query` printed the path as
/// `...Lukasz_?...` on a PC with code page 850: a file that does not
/// exist, and the entry was deleted.
#[tokio::test]
async fn an_entry_under_a_folder_the_code_page_lacks_is_not_orphaned() {
    let dir = TempDir::new("run_unicode");
    let sub = dir.create_dir("\u{141}ukasz_\u{20ac}");
    let program = sub.join("tool.exe");
    std::fs::write(&program, b"").unwrap();
    let on_c = program.to_string_lossy().starts_with(['C', 'c']);

    let commands = MockCommandRunner::new();
    let runner = WithRegistry {
        commands: commands.clone(),
        values: vec![RegValue {
            name: "Tool".to_string(),
            kind: "REG_SZ".to_string(),
            data: format!("\"{}\" --tray", program.display()),
        }],
    };
    let config = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module = RegistryStartupModule::with_runner(config, Arc::new(runner))
        .with_drive_type(Arc::new(drives));
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{:?}", issues[0].title);
    assert!(commands.executed().is_empty(), "{:?}", commands.executed());

    // What `reg query` made of the same path, a look-alike letter for
    // one that the code page lacks, is a file that is not there.
    let with = |from: char, to: &str| RegValue {
        name: "Tool".to_string(),
        kind: "REG_SZ".to_string(),
        data: format!("\"{}\" --tray", program.display()).replace(from, to),
    };
    assert_eq!(
        missing_target(&with('\u{141}', "L"), &drives).is_some(),
        on_c
    );
    // #268. Its `?` for a character without a look-alike is no name a
    // file can have: Windows answers with an error, not with "not
    // found", as it does for a volume that is locked or damaged. A
    // program that cannot be looked at is not a deleted one.
    assert_eq!(missing_target(&with('\u{20ac}', "?"), &drives), None);
}

// Some letters change their length in UTF-8 when lowercased: U+0130 grows
// from 2 bytes to 3, U+212B and U+212A shrink from 3 to 2 and 1.
#[test]
fn an_unquoted_path_with_a_dotted_capital_i_stops_at_its_extension() {
    assert_eq!(
        RegistryStartupModule::extract_exe_path("C:\\Users\\\u{130}lkay\\tool.exe /background"),
        Some(PathBuf::from("C:\\Users\\\u{130}lkay\\tool.exe"))
    );
}

/// Three shapes of a working entry that came out as a file that is not
/// there, and were ticked for deletion.
#[test]
fn an_unquoted_command_is_cut_where_windows_cuts_it() {
    let named = |command: &str| RegistryStartupModule::extract_exe_path(command);
    assert_eq!(
        named(r"C:\Tools\start.bat C:\Tools\app.exe"),
        Some(PathBuf::from(r"C:\Tools\start.bat"))
    );
    assert_eq!(
        named(r"C:\Users\john.exeter\AppData\app.exe --min"),
        Some(PathBuf::from(r"C:\Users\john.exeter\AppData\app.exe"))
    );
    assert_eq!(
        named(r"C:\Program Files\App\app.exe --tray"),
        Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
    );
    // No extension and several words: where the name ends is not known.
    assert_eq!(named(r"C:\Program Files\App\launcher --tray"), None);
    assert_eq!(
        named(r"C:\Tools\launcher"),
        Some(PathBuf::from(r"C:\Tools\launcher"))
    );

    // A program named without its extension is there when the .exe is.
    let fixed = |_: char| DRIVE_FIXED;
    let value = |data: String| RegValue {
        name: "Entry".to_string(),
        kind: "REG_SZ".to_string(),
        data,
    };
    let system32 = crate::utils::cmd::windows_root().join("System32");
    let system32 = system32.to_string_lossy();
    for working in [
        format!(r"{system32}\cmd /c rem"),
        format!(r"{system32}\cmd"),
        format!("\"{system32}\\cmd\" /c rem"),
        format!(r"{system32}\cmd.exe /c rem"),
    ] {
        assert_eq!(
            missing_target(&value(working.clone()), &fixed),
            None,
            "{working}"
        );
    }
    for gone in [
        format!(r"{system32}\winmedic-no-such-tool.exe /x"),
        format!(r"{system32}\winmedic-no-such-tool"),
        format!("\"{system32}\\winmedic no such tool.exe\" /x"),
    ] {
        assert!(
            missing_target(&value(gone.clone()), &fixed).is_some(),
            "{gone}"
        );
    }
}

#[test]
fn an_unquoted_path_with_a_dotted_capital_i_and_no_arguments_does_not_panic() {
    assert_eq!(
        RegistryStartupModule::extract_exe_path("C:\\Users\\\u{130}lkay\\tool.exe"),
        Some(PathBuf::from("C:\\Users\\\u{130}lkay\\tool.exe"))
    );
}

#[test]
fn an_unquoted_path_with_angstrom_and_kelvin_signs_stops_at_its_extension() {
    assert_eq!(
        RegistryStartupModule::extract_exe_path(
            "C:\\Program Files\\\u{212B}\u{212A}\\tool.exe --min"
        ),
        Some(PathBuf::from(
            "C:\\Program Files\\\u{212B}\u{212A}\\tool.exe"
        ))
    );
}

#[test]
fn unquoted_orphaned_entry_under_program_files_x86_is_detected_despite_existing_dir_prefix() {
    let dir = TempDir::new("reg_startup_pf_x86");
    // Real space-delimited prefix directory (mirrors `C:\Program Files` existing
    // alongside `C:\Program Files (x86)\OldApp\old.exe`).
    let _prefix_dir = dir.create_dir("Program Files");
    let present_dir = dir.create_dir(r"Program Files (x86)\PresentApp");
    let present_exe = present_dir.join("app.exe");
    std::fs::write(&present_exe, b"exe").unwrap();

    let missing_exe = dir.join(r"Program Files (x86)\OldApp\old.exe");
    let fixed = |_: char| DRIVE_FIXED;
    let value = |data: String| RegValue {
        name: "Entry".to_string(),
        kind: "REG_SZ".to_string(),
        data,
    };

    assert_eq!(
        missing_target(&value(format!("{} --tray", missing_exe.display())), &fixed),
        Some(missing_exe.clone()),
        "existing directory prefix must not hide an orphaned unquoted executable"
    );
    assert_eq!(
        missing_target(&value(format!("{} --tray", present_exe.display())), &fixed),
        None,
        "existing unquoted executable under Program Files (x86) must not be flagged"
    );

    // If an actual file exists at a CreateProcessW prefix (e.g. `Program Files.exe`),
    // Windows would execute it, so the entry must NOT be treated as orphaned.
    let prefix_exe = dir.join("Program Files.exe");
    std::fs::write(&prefix_exe, b"exe").unwrap();
    assert_eq!(
        missing_target(&value(format!("{} --tray", missing_exe.display())), &fixed),
        None,
        "an existing executable file at a space-separated prefix must prevent orphan removal"
    );
}

#[tokio::test]
async fn scan_and_remove_orphans_handles_unquoted_program_files_x86_entry() {
    let dir = TempDir::new("reg_startup_pf_x86_fix");
    let _prefix_dir = dir.create_dir("Program Files");
    let missing_exe = dir.join(r"Program Files (x86)\OldApp\old.exe");
    let unquoted_cmd = format!("{} --tray", missing_exe.display());

    let run_key_with_orphan = format!(
        "\r\nHKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    OldApp    REG_SZ    {unquoted_cmd}\r\n"
    );
    let empty_run_key =
        "\r\nHKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n";

    let mock = MockCommandRunner::new();
    mock.add_response("HKLM", CmdOutput::ok(run_key_with_orphan));
    mock.add_response("HKCU", CmdOutput::with_output(1, "", "not found"));
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock.add_response_after("reg.exe delete", "HKLM", CmdOutput::ok(empty_run_key));

    let fixed = Arc::new(|_: char| DRIVE_FIXED);
    let config = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let m =
        RegistryStartupModule::with_runner(config, Arc::new(mock.clone())).with_drive_type(fixed);

    let issues = m.scan(None).await.unwrap();
    let expected_id = issue_id(RUN_KEYS[1].1, "OldApp");
    assert!(
        issues.iter().any(|i| i.id == expected_id),
        "scan must report unquoted orphaned entry under Program Files (x86): {issues:?}"
    );

    let msg = m.fix(&expected_id, None).await.unwrap();
    assert!(msg.contains("'OldApp'"), "{msg}");
    assert!(
        mock.executed().contains(
            &r"reg.exe delete HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v OldApp /f"
                .to_string()
        ),
        "{:?}",
        mock.executed()
    );
}
