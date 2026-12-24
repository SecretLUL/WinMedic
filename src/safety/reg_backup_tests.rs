use super::test_support::*;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use std::sync::Mutex;

/// Minimal scoped temp directory; the crate has no dev-dependency on `tempfile`.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = format!(
            "winmedic_regbackup_{}_{}_{:?}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The Fast Startup key as `reg export` wrote it on Windows 11.
const POWER_EXPORT: &[u8] =
    include_bytes!("../../tests/fixtures/files/reg_export_session_manager_power.bin");
const POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";

/// The export of the Fast Startup key with `extra` after its last value.
fn power_export_and(extra: &str) -> Vec<u8> {
    utf16(&format!("{}{extra}", text_of(POWER_EXPORT)))
}

#[test]
fn an_export_of_the_key_and_the_keys_below_it_is_importable() {
    for key in [
        POWER_KEY,
        r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\Power\",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
    ] {
        assert_eq!(check_contents(POWER_EXPORT, key), Ok(()), "{key}");
    }
    let below = power_export_and(
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\PowerSettings]\r\n\"x\"=dword:00000001\r\n\r\n",
    );
    assert_eq!(check_contents(&below, POWER_KEY), Ok(()));
}

#[test]
fn an_export_that_writes_to_another_key_is_not_importable() {
    let run_key = power_export_and(
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"x\"=\"C:\\\\x.exe\"\r\n\r\n",
    );
    let refused = check_contents(&run_key, POWER_KEY).unwrap_err();
    assert!(
        refused.contains(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        "{refused}"
    );

    let other = [
        // A key whose name only starts like the backed-up one.
        power_export_and(
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PowerX]\r\n",
        ),
        // The key itself, deleted.
        power_export_and(
            "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power]\r\n",
        ),
        // A key line after a lone CR, or indented.
        utf16(&format!(
            "{}\r[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n",
            text_of(POWER_EXPORT).trim_end()
        )),
        power_export_and("  [HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n"),
        // The same key under another of its names.
        utf16(&text_of(POWER_EXPORT).replace("CurrentControlSet", "ControlSet001")),
    ];
    for export in other {
        assert!(
            check_contents(&export, POWER_KEY).is_err(),
            "{}",
            text_of(&export)
                .lines()
                .filter(|line| line.contains('['))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}

#[test]
fn only_what_reg_export_writes_is_importable() {
    let text = text_of(POWER_EXPORT);
    let not_exports = [
        // UTF-8 without a byte order mark, and UTF-16 cut in a character.
        text.as_bytes().to_vec(),
        POWER_EXPORT[..POWER_EXPORT.len() - 1].to_vec(),
        // Another first line.
        utf16(&text.replacen(REG_EXPORT_SIGNATURE, "", 1)),
        utf16(&text.replacen(REG_EXPORT_SIGNATURE, "REGEDIT4", 1)),
        // A value before the first key, and a NUL character.
        utf16(&text.replacen("\r\n\r\n[", "\r\n\r\n\"x\"=dword:00000001\r\n[", 1)),
        utf16(&text.replacen("\"AcPolicy\"", "\"Ac\0Policy\"", 1)),
    ];
    for export in not_exports {
        assert!(check_contents(&export, POWER_KEY).is_err());
    }
    // A record that names a whole root key allows nothing.
    assert!(check_contents(POWER_EXPORT, "HKLM").is_err());
}

/// `reg export` writing `export` to the file it names, and `reg import`.
fn reg(export: &[u8]) -> MockCommandRunner {
    let runner = MockCommandRunner::new();
    runner.add_written_file("reg.exe export", 2, export);
    runner.add_response("reg.exe export", CmdOutput::ok(""));
    runner.add_response("reg.exe import", CmdOutput::ok(""));
    runner
}

fn imported(runner: &MockCommandRunner) -> bool {
    runner
        .executed()
        .iter()
        .any(|c| c.starts_with("reg.exe import"))
}

/// Where Windows has `path`, which is what `reg import` is given.
fn resolved(path: &str) -> String {
    acl::plain(&std::fs::canonicalize(path).unwrap())
        .to_string_lossy()
        .into_owned()
}

#[tokio::test]
async fn a_backup_is_anchored_listed_and_imported() {
    let dir = TempDir::new("anchored");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(POWER_EXPORT);

    let record = mgr
        .export_key_with(&runner, POWER_KEY, "Before turning Fast Startup off")
        .await
        .unwrap();
    assert_eq!(record.key_path, POWER_KEY);
    assert_eq!(std::fs::read(&record.file_path).unwrap(), POWER_EXPORT);
    // Read from the anchors, as the next start of the window reads them.
    assert_eq!(
        RegBackupManager::with_dir(dir.path.clone()).list_backups(),
        std::slice::from_ref(&record)
    );

    mgr.restore_key_with(&runner, &record.file_path)
        .await
        .unwrap();
    assert_eq!(
        runner.executed().last(),
        Some(&format!("reg.exe import {}", resolved(&record.file_path)))
    );
}

/// #252: two dead entries in the same Run key are repaired within the
/// same second, each after an export of the key. Both backups are kept,
/// under their own names, and both can be rolled back.
#[tokio::test]
async fn a_second_backup_of_the_same_key_does_not_replace_the_first() {
    let dir = TempDir::new("same_second");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(POWER_EXPORT);
    let first = mgr
        .export_key_with(&runner, POWER_KEY, "before the first repair")
        .await
        .unwrap();
    let second = mgr
        .export_key_with(&runner, POWER_KEY, "before the second repair")
        .await
        .unwrap();

    assert_ne!(first.id, second.id);
    assert!(Path::new(&first.file_path).is_file());
    assert!(Path::new(&second.file_path).is_file());
    let listed: Vec<String> = mgr.list_backups().into_iter().map(|r| r.id).collect();
    assert!(
        listed.contains(&first.id) && listed.contains(&second.id),
        "{listed:?}"
    );
}

/// The name a backup gets when its second is taken already, whatever the
/// clock did between the two exports of the test above.
#[test]
fn a_name_that_is_taken_gets_a_number() {
    let dir = TempDir::new("free_name");
    assert_eq!(free_name(&dir.path, "reg_1_key", "reg"), "reg_1_key.reg");
    std::fs::write(dir.path.join("reg_1_key.reg"), b"first").unwrap();
    assert_eq!(free_name(&dir.path, "reg_1_key", "reg"), "reg_1_key_2.reg");
    std::fs::write(dir.path.join("reg_1_key_2.reg"), b"second").unwrap();
    assert_eq!(free_name(&dir.path, "reg_1_key", "reg"), "reg_1_key_3.reg");

    // A copy does not replace the one before it either.
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let one = mgr.save_copy("hosts_1.bak", b"one").unwrap();
    let two = mgr.save_copy("hosts_1.bak", b"two").unwrap();
    assert_ne!(one, two);
    assert_eq!(std::fs::read(&one).unwrap(), b"one");
    assert_eq!(std::fs::read(&two).unwrap(), b"two");
    assert!(write_new(&one, b"three").is_err());
    assert_eq!(std::fs::read(&one).unwrap(), b"one");
}

#[tokio::test]
async fn a_backup_reg_export_did_not_write_is_not_kept() {
    let dir = TempDir::new("not_written");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let refused = mgr
        .export_key_with(
            &MockCommandRunner::with_default_success(),
            POWER_KEY,
            "test",
        )
        .await
        .unwrap_err();
    assert!(refused.starts_with("The backup was not kept"), "{refused}");
    assert!(mgr.list_backups().is_empty());
}

#[tokio::test]
async fn a_backup_whose_content_changed_is_not_imported() {
    let dir = TempDir::new("changed");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(POWER_EXPORT);
    let record = mgr
        .export_key_with(&runner, POWER_KEY, "Before turning Fast Startup off")
        .await
        .unwrap();

    // Fast Startup on again: still that key alone, which the content
    // check lets through.
    let changed = utf16(&text_of(POWER_EXPORT).replace(
        "\"HiberbootEnabled\"=dword:00000000",
        "\"HiberbootEnabled\"=dword:00000001",
    ));
    assert_eq!(check_contents(&changed, POWER_KEY), Ok(()));
    std::fs::write(&record.file_path, changed).unwrap();

    let refused = mgr
        .restore_key_with(&runner, &record.file_path)
        .await
        .unwrap_err();
    assert!(refused.contains("content has changed"), "{refused}");
    assert!(!imported(&runner));
}

#[tokio::test]
async fn a_backup_without_an_anchor_is_not_imported() {
    let dir = TempDir::new("unanchored");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(POWER_EXPORT);

    // A good export WinMedic did not write.
    let stray = dir.path.join("reg_20261009_120000_stray.reg");
    std::fs::write(&stray, POWER_EXPORT).unwrap();
    let refused = mgr
        .restore_key_with(&runner, &stray.to_string_lossy())
        .await
        .unwrap_err();
    assert!(refused.contains("has no anchor"), "{refused}");

    // One it wrote, whose anchor is gone.
    let record = mgr
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap();
    mgr.create_anchors()
        .unwrap()
        .delete_subkey(&record.id)
        .unwrap();
    let refused = mgr
        .restore_key_with(&runner, &record.file_path)
        .await
        .unwrap_err();
    assert!(refused.contains("has no anchor"), "{refused}");
    assert!(mgr.list_backups().is_empty());
    assert!(!imported(&runner));
}

/// The content check reads the key from the anchor, not from the file.
#[tokio::test]
async fn a_backup_may_only_write_the_key_its_anchor_names() {
    let dir = TempDir::new("other_key");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(POWER_EXPORT);
    let record = mgr
        .export_key_with(
            &runner,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "test",
        )
        .await
        .unwrap();

    let refused = mgr
        .restore_key_with(&runner, &record.file_path)
        .await
        .unwrap_err();
    assert!(
        refused.contains("Session Manager\\Power, which is neither"),
        "{refused}"
    );
    assert!(!imported(&runner));
}

/// What `reg export` writes for a value whose data holds a line break and
/// a key line: anchored as written, and still not imported.
#[tokio::test]
async fn the_content_check_still_guards_an_anchored_backup() {
    let dir = TempDir::new("injected");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(&power_export_and(
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n\"x\"=dword:00000001\r\n",
    ));
    let record = mgr
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap();

    let refused = mgr
        .restore_key_with(&runner, &record.file_path)
        .await
        .unwrap_err();
    assert!(
        refused.contains(r"HKEY_LOCAL_MACHINE\SOFTWARE\X"),
        "{refused}"
    );
    assert!(!imported(&runner));
}

#[tokio::test]
async fn only_a_file_in_the_backup_folder_is_imported() {
    let dir = TempDir::new("elsewhere");
    let mgr = RegBackupManager::with_dir(dir.path.join("backups"));
    let runner = reg(POWER_EXPORT);
    let record = mgr
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap();

    // The same file under the same name, beside the folder.
    let beside = dir.path.join(&record.id);
    std::fs::copy(&record.file_path, &beside).unwrap();
    let sneaky = dir.path.join("backups").join("..").join(&record.id);
    for path in [&beside, &sneaky] {
        let refused = mgr
            .restore_key_with(&runner, &path.to_string_lossy())
            .await
            .unwrap_err();
        assert!(refused.contains("it is not in"), "{refused}");
    }
    assert!(!imported(&runner));
}

/// `reg.exe` that writes `export` like `reg export`, and that, while it
/// runs, tries what someone else could do to the file and its folder.
/// What worked is kept in `worked`.
struct Meddling {
    export: Vec<u8>,
    worked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl CommandRunner for Meddling {
    async fn run(&self, _: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
        let (file, attempts): (&Path, &[&str]) = match args {
            ["export", _, file, ..] => {
                std::fs::write(file, &self.export).unwrap();
                // Nothing holds the new file yet; the folder is held.
                (Path::new(file), &["rename the folder"])
            }
            ["import", file] => (
                Path::new(file),
                &["write", "delete", "rename", "rename the folder"],
            ),
            _ => return Err(format!("not reg export or import: {args:?}")),
        };
        let folder = file.parent().unwrap();
        for attempt in attempts {
            let result = match *attempt {
                "write" => std::fs::OpenOptions::new().write(true).open(file).map(drop),
                "delete" => std::fs::remove_file(file),
                "rename" => std::fs::rename(file, file.with_extension("moved")),
                _ => std::fs::rename(folder, folder.with_extension("moved")),
            };
            if result.is_ok() {
                self.worked
                    .lock()
                    .unwrap()
                    .push(format!("{attempt} during {}", args[0]));
            }
        }
        Ok(CmdOutput::ok(""))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<tokio::sync::mpsc::Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, timeout).await
    }
}

#[tokio::test]
async fn the_backup_and_its_folder_stay_put_while_reg_runs() {
    let dir = TempDir::new("held");
    let mgr = RegBackupManager::with_dir(dir.path.join("backups"));
    let meddling = Meddling {
        export: POWER_EXPORT.to_vec(),
        worked: Mutex::new(Vec::new()),
    };

    let record = mgr
        .export_key_with(&meddling, POWER_KEY, "test")
        .await
        .unwrap();
    mgr.restore_key_with(&meddling, &record.file_path)
        .await
        .unwrap();

    assert_eq!(meddling.worked.lock().unwrap().as_slice(), &[] as &[String]);
    assert_eq!(std::fs::read(&record.file_path).unwrap(), POWER_EXPORT);
}

/// `C:\` and the temp folder let the account running the tests do
/// anything, so the checks the real folder gets turn this one down:
/// nothing is written into it.
#[tokio::test]
async fn a_folder_others_can_change_is_not_written_into() {
    let dir = TempDir::new("checked");
    let mgr = RegBackupManager::checked_at(dir.path.clone());
    let runner = reg(POWER_EXPORT);

    let refused = mgr
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap_err();
    assert!(refused.contains("cannot be used"), "{refused}");
    assert!(refused.contains("delete that folder"), "{refused}");
    assert!(mgr.save_copy("hosts_20261009_120000.bak", b"x").is_err());
    assert!(runner.executed().is_empty());
    assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 0);
}

#[cfg(windows)]
fn create_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let made = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

#[tokio::test]
async fn a_backup_folder_that_is_a_link_is_not_used() {
    let dir = TempDir::new("junction");
    let target = dir.path.join("target");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path.join("backups");
    create_junction(&link, &target);

    let mgr = RegBackupManager::with_dir(link.clone());
    let runner = reg(POWER_EXPORT);
    let refused = mgr
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap_err();
    assert!(refused.contains("is a link"), "{refused}");
    assert!(runner.executed().is_empty());
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    // The junction itself, not what it points at.
    std::fs::remove_dir(&link).unwrap();
}

/// Every key in a hive file lets Everyone change it, so the checks the
/// real anchors get turn this one down.
#[tokio::test]
async fn an_anchor_others_can_change_is_not_trusted() {
    let dir = TempDir::new("anchor_rights");
    let runner = reg(POWER_EXPORT);
    let record = RegBackupManager::with_dir(dir.path.clone())
        .export_key_with(&runner, POWER_KEY, "test")
        .await
        .unwrap();
    let mgr = RegBackupManager::checked_at(dir.path.clone());

    let refused = mgr
        .restore_key_with(&runner, &record.file_path)
        .await
        .unwrap_err();
    assert!(refused.contains("can change its anchor"), "{refused}");
    assert!(!imported(&runner));
}

#[test]
fn backups_are_listed_oldest_first() {
    let dir = TempDir::new("order");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let record = |id: &str, timestamp: &str| BackupRecord {
        id: id.to_string(),
        timestamp: timestamp.to_string(),
        description: format!("backup {id}"),
        key_path: POWER_KEY.to_string(),
        file_path: dir.path.join(id).to_string_lossy().into_owned(),
        kind: BackupKind::Registry,
    };
    let records = [
        record("reg_b.reg", "2026-10-09 08:00:00"),
        record("reg_c.reg", "2026-10-08 12:00:00"),
        record("reg_a.reg", "2026-10-09 08:00:00"),
    ];
    for record in &records {
        mgr.anchor(record, &sha256(POWER_EXPORT)).unwrap();
    }

    let ids: Vec<String> = mgr.list_backups().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, ["reg_c.reg", "reg_a.reg", "reg_b.reg"]);
}

#[test]
fn only_the_real_folder_is_checked_and_anchored_in_hklm() {
    let real = default_backup_dir();
    assert!(real.is_absolute(), "{}", real.display());
    assert!(real.ends_with(r"WinMedic\backups"), "{}", real.display());
    let mgr = RegBackupManager::new();
    assert!(mgr.checked);
    assert_eq!(mgr.hive, None);

    let test = RegBackupManager::with_dir(std::env::temp_dir());
    assert!(!test.checked);
    assert_eq!(test.hive, Some(std::env::temp_dir().join(HIVE_FILE)));
}

#[test]
fn a_test_cannot_reach_the_real_anchors() {
    let mgr = RegBackupManager::new();
    assert!(mgr.create_anchors().is_err());
    assert!(mgr.open_anchors().unwrap().is_none());
}

#[test]
fn building_a_manager_creates_no_folder() {
    let dir = std::env::temp_dir().join(format!(
        "winmedic_regbackup_not_created_{}",
        std::process::id()
    ));
    let mgr = RegBackupManager::with_dir(dir.join("backups"));
    assert!(mgr.list_backups().is_empty());
    assert!(!dir.exists());
}

/// `reg query` of the Fast Startup key on Windows 11, the key the export
/// above was taken of.
const POWER_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_session_manager_power.bin");

#[test]
fn a_number_is_written_as_reg_export_writes_it() {
    let export = text_of(POWER_EXPORT);
    let keys = registry::parse_reg_query(&crate::utils::decode::decode_output(POWER_QUERY));
    // Values both captures agree on; the boot times changed in between.
    for name in [
        "HBFlagsSwitch",
        "HiberbootEnabled",
        "SleepStudyDeviceAccountingLevel",
        "WatchdogResumeTimeout",
        "WatchdogSleepTimeout",
        "TotalResumeTime",
    ] {
        let value = registry::find(&keys, POWER_KEY, name).unwrap();
        let written = text_of(&dword_export(POWER_KEY, value).unwrap());
        let mut lines = written.lines().filter(|line| !line.is_empty());
        assert_eq!(lines.next(), Some(REG_EXPORT_SIGNATURE));
        for line in lines {
            assert!(export.lines().any(|real| real == line), "{name}: {line}");
        }
    }
}

/// Every kind of value in the two captured exports cuts out as the lines
/// `reg export` wrote for it, under the key's own line: numbers, a QWORD
/// and binary values over several lines from the Fast Startup key; from a
/// graphics card's key strings, an empty one, an expandable one, a name
/// with a space, and multi-strings of one path and of four.
#[test]
fn a_value_is_cut_from_the_export_line_for_line() {
    let display = [
        "DriverDesc",
        "LDA_ChainDescriptor",
        "AMDKMPFD",
        "Adaptive De-interlacing",
        "OpenGLDriverName",
        "OpenGLDriverNameWow",
        "UserModeDriverName",
    ];
    let power = [
        "AcPolicy",
        "HiberbootEnabled",
        "KernelPagesWritten",
        "SystemPowerPolicy",
    ];
    for (export, key, names) in [
        (POWER_EXPORT, POWER_KEY, &power[..]),
        (DISPLAY_EXPORT, DISPLAY_KEY, &display[..]),
    ] {
        let text = text_of(export);
        let header = text
            .split("\r\n")
            .find(|line| line.starts_with('['))
            .unwrap();
        for name in names {
            let cut = cut_value(export, key, name).unwrap();
            assert_eq!(
                text_of(&cut),
                format!(
                    "{REG_EXPORT_SIGNATURE}\r\n\r\n{header}\r\n{}\r\n\r\n",
                    value_lines(&text, name)
                ),
                "{name}"
            );
            assert_eq!(check_contents(&cut, key), Ok(()), "{name}");
        }
    }
    // As in the registry, a value's name is the same in any case.
    assert!(cut_value(POWER_EXPORT, POWER_KEY, "hiberbootenabled").is_ok());
}

#[test]
fn only_a_value_of_the_key_itself_is_cut() {
    let below = power_export_and(
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\PowerSettings]\r\n\"Extra\"=dword:00000001\r\n\r\n",
    );
    assert!(cut_value(&below, POWER_KEY, "Extra").is_err());
    assert!(cut_value(&below, &format!("{POWER_KEY}\\PowerSettings"), "Extra").is_ok());
    assert!(cut_value(POWER_EXPORT, POWER_KEY, "NoSuchValue").is_err());
    // The graphics card's first subkey, as captured.
    assert!(cut_value(DISPLAY_EXPORT, DISPLAY_KEY, "KMD_ACR_State").is_err());
    assert!(
        cut_value(
            DISPLAY_EXPORT,
            &format!("{DISPLAY_KEY}\\ACR"),
            "KMD_ACR_State"
        )
        .is_ok()
    );
}

/// What the tests of other modules build a changed graphics card's export
/// with writes a multi-string as `reg export` wrote the captured ones.
#[test]
fn a_path_is_written_as_reg_export_writes_it() {
    let text = text_of(DISPLAY_EXPORT);
    for (name, path) in [("OpenGLDriverName", ICD), ("OpenGLDriverNameWow", ICD_WOW)] {
        assert_eq!(
            hex7_lines(&format!("\"{name}\"=hex(7):"), path),
            value_lines(&text, name)
        );
        assert_eq!(with_path(DISPLAY_EXPORT, name, path), DISPLAY_EXPORT);
    }
    let elsewhere = with_path(DISPLAY_EXPORT, "OpenGLDriverName", r"C:\x\atig6pxx.dll");
    assert_eq!(
        text_of(&cut_value(&elsewhere, DISPLAY_KEY, "OpenGLDriverName").unwrap()),
        format!(
            "{REG_EXPORT_SIGNATURE}\r\n\r\n[{}]\r\n\"OpenGLDriverName\"=hex(7):43,00,3a,00,5c,00,78,00,5c,00,61,00,74,00,69,00,67,\\\r\n  00,36,00,70,00,78,00,78,00,2e,00,64,00,6c,00,6c,00,00,00,00,00\r\n\r\n",
            registry::expand_hive(DISPLAY_KEY)
        )
    );
}

#[test]
fn a_value_the_export_did_not_write_whole_is_not_cut() {
    for broken in [
        // A string broken by a line break inside it.
        "\"Text\"=\"C:\\\\a\r\nb\"\r\n",
        // A string whose last quote is escaped, so it is not closed.
        "\"Text\"=\"C:\\\\a\\\"\r\n",
        // Binary data that says it goes on, and does not.
        "\"Text\"=hex(7):43,00,\\\r\n\r\n",
    ] {
        let export = power_export_and(broken);
        assert!(cut_value(&export, POWER_KEY, "Text").is_err(), "{broken}");
    }
    let closed = power_export_and("\"Text\"=\"C:\\\\a\\\\\"\r\n");
    assert!(cut_value(&closed, POWER_KEY, "Text").is_ok());
    assert!(cut_value(b"no UTF-16", POWER_KEY, "AcPolicy").is_err());
}

/// The OpenGL drivers in the captured graphics card's key.
const ICD: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\u0203304.inf_amd64_a6e5a337568ce3f0\B026373\atig6pxx.dll";
const ICD_WOW: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\u0203304.inf_amd64_a6e5a337568ce3f0\B026373\atiglpxx.dll";

/// `reg query <DISPLAY_KEY> /v OpenGLDriverName` on Windows 11.
const ICD_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name.bin");

/// `reg query ... /v SvcHostSplitThresholdInKB` on Windows 11, with the
/// value a tuning tool had left on 2026-10-08: 32 GB.
fn split_threshold_query() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
    ))
    .replace("0x380000", "0x2000000")
}

const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";

#[tokio::test]
async fn a_value_backup_holds_that_value_alone_and_is_imported() {
    let dir = TempDir::new("value");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = MockCommandRunner::new();
    runner.add_response(
        "query HKLM\\SYSTEM\\CurrentControlSet\\Control /v SvcHostSplitThresholdInKB",
        CmdOutput::ok(split_threshold_query()),
    );
    runner.add_response("reg.exe import", CmdOutput::ok(""));

    let record = mgr
        .export_value_with(
            &runner,
            CONTROL_KEY,
            "SvcHostSplitThresholdInKB",
            "Before resetting SvcHostSplitThresholdInKB",
        )
        .await
        .unwrap();
    let bytes = std::fs::read(&record.file_path).unwrap();
    assert_eq!(
        text_of(&bytes),
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control]\r\n\"SvcHostSplitThresholdInKB\"=dword:02000000\r\n\r\n"
    );
    assert_eq!(record.key_path, CONTROL_KEY);
    assert_eq!(mgr.list_backups(), std::slice::from_ref(&record));

    mgr.restore_key_with(&runner, &record.file_path)
        .await
        .unwrap();
    assert!(
        runner
            .executed()
            .contains(&format!("reg.exe import {}", resolved(&record.file_path)))
    );
}

/// `reg query <DISPLAY_KEY> /v OpenGLDriverName` as captured, printing
/// `path` as the value.
fn icd_query(path: &str) -> CmdOutput {
    let query = crate::utils::decode::decode_output(ICD_QUERY);
    assert!(query.contains(ICD));
    CmdOutput::ok(query.replace(ICD, path))
}

/// The backup holds the value as `reg export` wrote it, not as `reg
/// query` printed it: here the console's code page has made a `?` of a
/// character, which the backup does not put back.
#[tokio::test]
async fn a_text_backup_is_the_values_lines_from_reg_export() {
    let dir = TempDir::new("text_value");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = reg(DISPLAY_EXPORT);
    runner.add_response(
        "/v OpenGLDriverName",
        icd_query(&ICD.replace("B026373", "B0?6373")),
    );

    let record = mgr
        .export_value_with(
            &runner,
            DISPLAY_KEY,
            "OpenGLDriverName",
            "Before pointing the OpenGL driver at the installed one",
        )
        .await
        .unwrap();
    let bytes = std::fs::read(&record.file_path).unwrap();
    assert_eq!(
        text_of(&bytes),
        format!(
            "{REG_EXPORT_SIGNATURE}\r\n\r\n[{}]\r\n{}\r\n\r\n",
            registry::expand_hive(DISPLAY_KEY),
            value_lines(&text_of(DISPLAY_EXPORT), "OpenGLDriverName")
        )
    );
    assert_eq!(record.key_path, DISPLAY_KEY);
    assert_eq!(mgr.list_backups(), std::slice::from_ref(&record));
    let left: Vec<String> = std::fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !left.iter().any(|name| name.starts_with("export_")),
        "the export is deleted: {left:?}"
    );

    mgr.restore_key_with(&runner, &record.file_path)
        .await
        .unwrap();
    assert!(
        runner
            .executed()
            .contains(&format!("reg.exe import {}", resolved(&record.file_path)))
    );
}

#[tokio::test]
async fn no_text_backup_is_kept_when_reg_export_does_not_give_the_value() {
    let text = text_of(DISPLAY_EXPORT);
    let without_icd = utf16(&text.replacen(
        &format!("{}\r\n", value_lines(&text, "OpenGLDriverName")),
        "",
        1,
    ));
    let refused = CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert");
    for (case, export, answer) in [
        ("refused", DISPLAY_EXPORT.to_vec(), refused),
        ("not in it", without_icd, CmdOutput::ok("")),
        ("not an export", b"no UTF-16".to_vec(), CmdOutput::ok("")),
    ] {
        let dir = TempDir::new("text_refused");
        let mgr = RegBackupManager::with_dir(dir.path.clone());
        let runner = MockCommandRunner::new();
        runner.add_response("/v OpenGLDriverName", icd_query(ICD));
        runner.add_written_file("reg.exe export", 2, export);
        runner.add_response("reg.exe export", answer);

        let error = mgr
            .export_value_with(&runner, DISPLAY_KEY, "OpenGLDriverName", "test")
            .await
            .unwrap_err();
        assert!(error.contains("OpenGLDriverName"), "{case}: {error}");
        assert!(mgr.list_backups().is_empty(), "{case}");
        assert_eq!(
            std::fs::read_dir(&dir.path).unwrap().count(),
            0,
            "{case}: no backup kept, and the export deleted"
        );
    }
}

#[tokio::test]
async fn no_value_backup_is_kept_when_there_is_nothing_to_keep() {
    let dir = TempDir::new("value_refused");
    let mgr = RegBackupManager::with_dir(dir.path.clone());
    let runner = MockCommandRunner::new();
    runner.add_response(
        "/v Missing",
        CmdOutput::with_output(1, "\r\n\r\n", "FEHLER"),
    );
    runner.add_response(
        "/v Binary",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\r\n    Binary    REG_BINARY    0100\r\n\r\n",
        ),
    );
    runner.add_response(
        "/v Wide",
        CmdOutput::ok(
            "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\r\n    Wide    REG_QWORD    0x1\r\n\r\n",
        ),
    );

    for name in ["Missing", "Binary", "Wide", "Unanswered"] {
        let refused = mgr
            .export_value_with(&runner, CONTROL_KEY, name, "test")
            .await
            .unwrap_err();
        assert!(refused.contains(name), "{refused}");
    }
    assert!(mgr.list_backups().is_empty());
    assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 0);
}

#[tokio::test]
async fn a_value_backup_into_a_folder_others_can_change_is_not_kept() {
    let dir = TempDir::new("value_checked");
    let mgr = RegBackupManager::checked_at(dir.path.clone());
    let runner = MockCommandRunner::new();
    runner.add_response(
        "/v SvcHostSplitThresholdInKB",
        CmdOutput::ok(split_threshold_query()),
    );
    let refused = mgr
        .export_value_with(&runner, CONTROL_KEY, "SvcHostSplitThresholdInKB", "test")
        .await
        .unwrap_err();
    assert!(refused.contains("cannot be used"), "{refused}");
    assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 0);
}

#[test]
fn sanitize_filename_part_strips_ntfs_illegal_chars_and_caps_length() {
    let hostile = r#"HKLM\SOFTWARE\Bad:ADS*Name?With"Quotes<And>|Pipe\x07"#;
    let safe = sanitize_filename_part(hostile, 120);
    assert!(
        !safe.contains([':', '*', '?', '"', '<', '>', '|', '\\', '/']),
        "{safe}"
    );
    assert!(safe.chars().all(|c| !c.is_control()), "{safe}");

    let long_a = format!(r"HKLM\SOFTWARE\{}\A", "SubKey_".repeat(45));
    let long_b = format!(r"HKLM\SOFTWARE\{}\B", "SubKey_".repeat(45));
    assert!(long_a.len() > 255);
    let safe_a = sanitize_filename_part(&long_a, 120);
    let safe_b = sanitize_filename_part(&long_b, 120);
    assert!(safe_a.len() <= 120, "{}", safe_a.len());
    assert!(safe_b.len() <= 120, "{}", safe_b.len());
    assert_ne!(safe_a, safe_b, "distinct long keys must not collide");
}

#[test]
fn save_copy_numbers_duplicate_extensionless_names() {
    let dir = TempDir::new("extensionless_copy");
    let mgr = RegBackupManager::with_dir(dir.path.clone());

    let first = mgr.save_copy("hosts", b"first").unwrap();
    let second = mgr.save_copy("hosts", b"second").unwrap();
    assert_eq!(first.file_name().unwrap(), "hosts");
    assert_eq!(second.file_name().unwrap(), "hosts_2");
    assert_eq!(std::fs::read(&first).unwrap(), b"first");
    assert_eq!(std::fs::read(&second).unwrap(), b"second");
}

#[tokio::test]
async fn export_and_import_propagate_non_zero_exit_failures() {
    let dir = TempDir::new("reg_nonzero");
    let mgr = RegBackupManager::with_dir(dir.path.clone());

    // 1. `reg export` fails with non-zero exit code.
    let fail_export = MockCommandRunner::new();
    fail_export.add_response("reg.exe", CmdOutput::failed(1, "ERROR: Access is denied."));
    let err = mgr
        .export_key_with(&fail_export, r"HKLM\SOFTWARE\WinMedicTest", "desc")
        .await
        .unwrap_err();
    assert!(err.contains("Registry export failed"), "{err}");
    assert!(mgr.list_backups().is_empty());

    // 2. Successful export followed by `reg import` failing with non-zero exit code.
    let export_runner = MockCommandRunner::new();
    let export_bytes = reg_export_bytes(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\WinMedicTest]\r\n\"A\"=dword:00000001\r\n",
    );
    export_runner.add_written_file("reg.exe export", 2, export_bytes);
    export_runner.add_response("reg.exe export", CmdOutput::ok(""));
    let rec = mgr
        .export_key_with(&export_runner, r"HKLM\SOFTWARE\WinMedicTest", "desc")
        .await
        .unwrap();

    let fail_import = MockCommandRunner::new();
    fail_import.add_response(
        "reg.exe import",
        CmdOutput::failed(1, "ERROR: Error accessing the registry."),
    );
    let import_err = mgr
        .restore_key_with(&fail_import, &rec.file_path)
        .await
        .unwrap_err();
    assert!(
        import_err.contains("Registry import failed"),
        "{import_err}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn parent_junction_is_rejected_before_creating_or_writing_backups() {
    let dir = TempDir::new("parent_junction");
    let victim = dir.path.join("victim");
    std::fs::create_dir(&victim).unwrap();
    let junction = dir.path.join("WinMedic");
    create_junction(&junction, &victim);

    let backup_dir = junction.join("backups");
    let mgr = RegBackupManager::with_dir(backup_dir);
    let runner = MockCommandRunner::new();
    runner.add_response("reg.exe export", CmdOutput::ok(""));

    let err = mgr
        .export_key_with(&runner, r"HKLM\SOFTWARE\WinMedicTest", "test")
        .await
        .unwrap_err();
    assert!(
        err.contains("is a link") || err.contains("link or junction"),
        "{err}"
    );
    assert!(runner.executed().is_empty());
    assert!(
        !victim.join("backups").exists(),
        "parent junction traversal must never create child dirs inside victim"
    );
    assert!(mgr.save_copy("hosts.bak", b"data").is_err());

    // Even if `backups` already existed inside `victim`, open_folder_to_write
    // must still reject it via parent reparse check + GetFinalPathNameByHandleW.
    std::fs::create_dir(victim.join("backups")).unwrap();
    let err_existing = mgr.save_copy("hosts.bak", b"data").unwrap_err();
    assert!(
        err_existing.contains("is a link") || err_existing.contains("link or junction"),
        "{err_existing}"
    );
    assert_eq!(
        std::fs::read_dir(victim.join("backups")).unwrap().count(),
        0
    );

    let _ = std::fs::remove_dir(&junction);
}

#[cfg(windows)]
#[test]
fn winreg_reads_and_exports_non_oem_unicode_value_names_losslessly() {
    let dir = TempDir::new("unicode_val");
    let root = RegKey::load_app_key(dir.path.join("unicode.dat"), false).unwrap();
    let (key, _) = root.create_subkey("Drivers").unwrap();

    let unicode_name = "C:\\Users\\\u{0141}ukasz\\\u{041a}\u{0438}\u{0440}\u{0438}\u{043b}\u{043b}\u{0438}\u{0446}\u{0430}\\\u{65e5}\u{672c}\u{8a9e}\\icd.json";
    key.set_value(unicode_name, &0u32).unwrap();

    let read = registry::read_value_from_regkey(&key, unicode_name)
        .unwrap()
        .expect("Unicode value must be read losslessly");
    assert_eq!(read.name, unicode_name);
    assert_eq!(read.kind, "REG_DWORD");
    assert_eq!(read.number(), Some(0));

    let vulkan_key = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
    let bytes = dword_export(vulkan_key, &read).unwrap();
    assert_eq!(check_contents(&bytes, vulkan_key), Ok(()));
    let exported = reg_export_text(&bytes).unwrap();
    let escaped_name = reg_quoted(unicode_name);
    assert!(
        exported.contains(&format!("{escaped_name}=dword:00000000")),
        "{exported}"
    );

    // cut_value must also match Unicode value names cleanly in UTF-16 exports.
    let cut = cut_value(&bytes, vulkan_key, unicode_name).unwrap();
    assert_eq!(reg_export_text(&cut).unwrap(), exported);

    // Missing value returns Ok(None).
    assert_eq!(
        registry::read_value_from_regkey(&key, "NoSuchValue").unwrap(),
        None
    );

    // Unicode case-folding that changes UTF-8 byte length (`İ` -> `i\u{307}`).
    let turkish_export = reg_export_bytes(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Test]\r\n\"\u{0130}cd\"=\"ok\"\r\n\r\n",
    );
    let cut_turkish = cut_value(&turkish_export, r"HKLM\SOFTWARE\Test", "i\u{0307}cd").unwrap();
    assert!(
        reg_export_text(&cut_turkish)
            .unwrap()
            .contains("\"\u{0130}cd\"=\"ok\"")
    );

    drop((key, root));
}

#[cfg(windows)]
#[tokio::test]
async fn checked_open_folder_rejects_user_owned_parent_before_creating_backups() {
    let dir = TempDir::new("user_owned_parent");
    let parent = dir.path.join("WinMedic");
    std::fs::create_dir(&parent).unwrap();
    let backups = parent.join("backups");

    let mgr = RegBackupManager::checked_at(backups.clone());
    let runner = MockCommandRunner::new();
    runner.add_response("reg.exe export", CmdOutput::ok(""));

    let err = mgr
        .export_key_with(&runner, r"HKLM\SOFTWARE\WinMedicTest", "test")
        .await
        .unwrap_err();
    assert!(err.contains("cannot be used"), "{err}");
    assert!(err.contains("can change"), "{err}");
    assert!(
        !backups.exists(),
        "backups child directory must NOT be created inside a user-owned WinMedic parent"
    );
    assert!(runner.executed().is_empty());
}

#[tokio::test]
async fn backup_dword_value_anchors_and_restores_without_reg_export() {
    let dir = TempDir::new("backup_dword_value");
    let mgr = RegBackupManager::with_dir(dir.path.join("backups"));
    let key = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    let record = mgr
        .backup_dword_value(
            key,
            "DisableRegistryTools",
            2,
            "Before removing DisableRegistryTools",
        )
        .unwrap();
    assert_eq!(record.key_path, key);
    assert_eq!(record.description, "Before removing DisableRegistryTools");

    let bytes = std::fs::read(&record.file_path).unwrap();
    assert_eq!(&bytes[..2], b"\xFF\xFE");
    let text = reg_export_text(&bytes).unwrap();
    assert!(
        text.contains(r#""DisableRegistryTools"=dword:00000002"#),
        "{text}"
    );

    assert_eq!(mgr.list_backups(), std::slice::from_ref(&record));

    let runner = MockCommandRunner::new();
    runner.add_response("reg.exe import", CmdOutput::ok(""));
    mgr.restore_key_with(&runner, &record.file_path)
        .await
        .unwrap();
    assert_eq!(
        runner.executed(),
        vec![format!("reg.exe import {}", resolved(&record.file_path))]
    );
}

/// `reg import` leaves a value that was added after the backup, so undoing a
/// block reported success and blocked on. Only WinMedic's own later blocks
/// go: another program's, and those the backup holds, stay.
#[tokio::test]
async fn undoing_a_block_deletes_the_values_winmedic_added_since() {
    const HAD: &str = "{11111111-0000-0000-0000-000000000000}";
    const ADDED: &str = "{2222222A-0000-0000-0000-000000000000}";
    const FOREIGN: &str = "{33333333-0000-0000-0000-000000000000}";
    let long_key = SHELL_EXTENSIONS_BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    let export = reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n[{long_key}]\r\n\"{HAD}\"=\"{SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\"\r\n\r\n"
    ));
    let now = format!(
        "\r\n{long_key}\r\n    {HAD}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\r\n    {ADDED}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL\r\n    {FOREIGN}    REG_SZ    \r\n\r\n"
    );

    for (case, deleted) in [("deleted", true), ("access denied", false)] {
        let dir = TempDir::new("unblock");
        let mgr = RegBackupManager::with_dir(dir.path.join("backups"));
        let runner = reg(&export);
        runner.add_response("reg.exe query", CmdOutput::ok(now.clone()));
        runner.add_response(
            "reg.exe delete",
            if deleted {
                CmdOutput::ok("")
            } else {
                CmdOutput::with_output(1, "", "denied")
            },
        );
        let record = mgr
            .export_key_with(
                &runner,
                SHELL_EXTENSIONS_BLOCKED_KEY,
                "Before blocking NEW.DLL",
            )
            .await
            .unwrap();

        let restored = mgr.restore_key_with(&runner, &record.file_path).await;
        assert_eq!(restored.is_ok(), deleted, "{case}: {restored:?}");
        let deletes: Vec<String> = runner
            .executed()
            .into_iter()
            .filter(|c| c.starts_with("reg.exe delete"))
            .collect();
        assert_eq!(
            deletes,
            [format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {ADDED} /f"
            )],
            "{case}"
        );
    }
}

#[cfg(windows)]
#[tokio::test]
async fn zone_a_file_acl_recheck_rejects_user_writable_backup_on_inspect_and_restore() {
    let dir = TempDir::new("file_acl_recheck");
    let runner = reg(POWER_EXPORT);
    let writer = RegBackupManager::with_dir(dir.path.clone());
    let record = writer
        .export_key_with(&runner, POWER_KEY, "acl test")
        .await
        .unwrap();

    // Temp files are owned by the current test account, so enforcing the real
    // `Part::File` admin-only ACL check must fail closed on inspect, verify,
    // restore_backup_with, and restore_key_with without invoking `reg import`.
    let checked_file = RegBackupManager::checked_file_at(dir.path.clone());

    let listed = checked_file.inspect_backups().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, record.id);
    assert_eq!(
        listed[0].integrity_status,
        BackupIntegrityStatus::Unreadable
    );
    assert_eq!(listed[0].actual_sha256, None);

    let verify_err = checked_file.verify_backup(&record.id).unwrap_err();
    assert!(matches!(
        verify_err,
        RestoreError::Verification {
            ref inspection,
            failure: BackupVerificationFailure::UnsafeOrUnreadable,
        } if inspection.integrity_status == BackupIntegrityStatus::Unreadable
    ));

    let restore_err = checked_file
        .restore_backup_with(&runner, &record.id)
        .await
        .unwrap_err();
    assert!(matches!(
        restore_err,
        RestoreError::Verification {
            failure: BackupVerificationFailure::UnsafeOrUnreadable,
            ..
        }
    ));
    assert!(
        checked_file
            .restore_key_with(&runner, &record.file_path)
            .await
            .is_err()
    );
    assert!(!imported(&runner));
}

#[tokio::test]
async fn zone_a_size_cap_enforced_across_export_inspect_and_restore() {
    assert_eq!(MAX_REG_BACKUP_BYTES, 64 * 1024 * 1024);
    assert_eq!(
        RegBackupManager::new().max_backup_bytes,
        MAX_REG_BACKUP_BYTES
    );

    let exact_len = POWER_EXPORT.len() as u64;

    // 1. Export rejects a `.reg` payload exceeding the configured size cap.
    let export_dir = TempDir::new("cap_export");
    let small_cap =
        RegBackupManager::with_dir(export_dir.path.clone()).with_max_bytes(exact_len - 1);
    let runner = reg(POWER_EXPORT);
    assert!(
        small_cap
            .export_key_with(&runner, POWER_KEY, "oversized export")
            .await
            .is_err()
    );
    assert!(small_cap.list_backups().is_empty());

    // 2. Boundary check on inspect / verify / restore: exact == cap succeeds,
    //    exact == cap + 1 fails closed with zero `reg import` calls.
    let dir = TempDir::new("cap_read");
    let writer = RegBackupManager::with_dir(dir.path.clone());
    let record = writer
        .export_key_with(&runner, POWER_KEY, "cap boundary")
        .await
        .unwrap();

    for (case, cap, expect_verified) in [
        ("exact_cap_ok", exact_len, true),
        ("over_cap_rejected", exact_len - 1, false),
    ] {
        let mgr = RegBackupManager::with_dir(dir.path.clone()).with_max_bytes(cap);
        let import_runner = reg(POWER_EXPORT);

        let inspected = mgr.inspect_backups().unwrap();
        assert_eq!(inspected.len(), 1, "{case}");
        if expect_verified {
            assert_eq!(
                inspected[0].integrity_status,
                BackupIntegrityStatus::Verified,
                "{case}"
            );
            assert!(mgr.verify_backup(&record.id).is_ok(), "{case}");
            let outcome = mgr
                .restore_backup_with(&import_runner, &record.id)
                .await
                .unwrap();
            assert_eq!(
                outcome.inspection.integrity_status,
                BackupIntegrityStatus::Verified,
                "{case}"
            );
            assert!(imported(&import_runner), "{case}");
        } else {
            assert_eq!(
                inspected[0].integrity_status,
                BackupIntegrityStatus::Unreadable,
                "{case}"
            );
            assert!(
                matches!(
                    mgr.verify_backup(&record.id),
                    Err(RestoreError::Verification {
                        failure: BackupVerificationFailure::UnsafeOrUnreadable,
                        ..
                    })
                ),
                "{case}"
            );
            assert!(
                matches!(
                    mgr.restore_backup_with(&import_runner, &record.id).await,
                    Err(RestoreError::Verification {
                        failure: BackupVerificationFailure::UnsafeOrUnreadable,
                        ..
                    })
                ),
                "{case}"
            );
            assert!(!imported(&import_runner), "{case}");
        }
    }
}

#[tokio::test]
async fn zone_a_verify_and_single_pass_restore_contracts() {
    let dir = TempDir::new("zone_a_contracts");
    let backup_dir = dir.path.join("backups");
    let mgr = RegBackupManager::with_dir(backup_dir.clone());
    let runner = reg(POWER_EXPORT);

    let valid = mgr
        .export_key_with(&runner, POWER_KEY, "valid")
        .await
        .unwrap();
    let tampered = mgr
        .export_key_with(&runner, POWER_KEY, "tampered")
        .await
        .unwrap();
    let modified = utf16(&text_of(POWER_EXPORT).replace(
        "\"HiberbootEnabled\"=dword:00000000",
        "\"HiberbootEnabled\"=dword:00000001",
    ));
    std::fs::write(&tampered.file_path, modified).unwrap();

    let wrong_scope = mgr
        .export_key_with(
            &runner,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "wrong scope",
        )
        .await
        .unwrap();
    let missing_file = mgr
        .export_key_with(&runner, POWER_KEY, "missing")
        .await
        .unwrap();
    std::fs::remove_file(&missing_file.file_path).unwrap();

    let stray_id = "reg_20261220_000000_stray.reg";
    std::fs::write(backup_dir.join(stray_id), POWER_EXPORT).unwrap();

    // 1. inspect_backups returns all anchored entries with structured statuses.
    let inspected = mgr.inspect_backups().unwrap();
    assert_eq!(inspected.len(), 4);
    let status_of = |id: &str| {
        inspected
            .iter()
            .find(|item| item.id == id)
            .map(|item| item.integrity_status)
    };
    assert_eq!(status_of(&valid.id), Some(BackupIntegrityStatus::Verified));
    assert_eq!(
        status_of(&tampered.id),
        Some(BackupIntegrityStatus::Sha256Mismatch)
    );
    assert_eq!(
        status_of(&wrong_scope.id),
        Some(BackupIntegrityStatus::ContentInvalid)
    );
    assert_eq!(
        status_of(&missing_file.id),
        Some(BackupIntegrityStatus::FileMissing)
    );
    assert_eq!(status_of(stray_id), None);

    // 2. Table of verify_backup failure variants.
    type RestoreErrCheck = fn(&RestoreError) -> bool;
    let verify_cases: &[(&str, &str, RestoreErrCheck)] = &[
        ("invalid_id", "../escape.reg", |e| {
            matches!(e, RestoreError::Lookup(BackupLookupError::InvalidId(_)))
        }),
        ("not_found_no_stray", "reg_unknown.reg", |e| {
            matches!(
                e,
                RestoreError::Lookup(BackupLookupError::NotFound {
                    stray_file_present: false
                })
            )
        }),
        ("not_found_with_stray", stray_id, |e| {
            matches!(
                e,
                RestoreError::Lookup(BackupLookupError::NotFound {
                    stray_file_present: true
                })
            )
        }),
        ("sha256_mismatch", &tampered.id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::Sha256Mismatch,
                    ..
                }
            )
        }),
        ("content_invalid", &wrong_scope.id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::ContentInvalid,
                    ..
                }
            )
        }),
        ("file_missing", &missing_file.id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::FileMissing,
                    ..
                }
            )
        }),
    ];
    for (case, id, check) in verify_cases {
        let err = mgr.verify_backup(id).unwrap_err();
        assert!(check(&err), "case '{case}': unexpected {err:?}");
    }

    // 3. Checked anchor rejects untrusted test hive with UntrustedAnchor.
    let checked = RegBackupManager::checked_at(backup_dir.clone());
    assert!(matches!(
        checked.verify_backup(&valid.id),
        Err(RestoreError::Verification {
            failure: BackupVerificationFailure::UntrustedAnchor,
            ..
        })
    ));

    // 4. Single-pass restore holds both folder and file locked across `reg import`.
    let meddling = Meddling {
        export: POWER_EXPORT.to_vec(),
        worked: Mutex::new(Vec::new()),
    };
    let outcome = mgr.restore_backup_with(&meddling, &valid.id).await.unwrap();
    assert_eq!(outcome.inspection.id, valid.id);
    assert_eq!(
        outcome.inspection.integrity_status,
        BackupIntegrityStatus::Verified
    );
    assert_eq!(
        outcome.inspection.actual_sha256.as_deref(),
        Some(outcome.inspection.expected_sha256.as_str())
    );
    assert!(meddling.worked.lock().unwrap().is_empty());
}

#[cfg(windows)]
#[tokio::test]
async fn zone_a_inspect_and_verify_reject_junctioned_backup_dir_and_hive() {
    let dir = TempDir::new("zone_a_junction_anchors");
    let target = dir.path.join("target");
    std::fs::create_dir(&target).unwrap();
    let runner = reg(POWER_EXPORT);
    let record = RegBackupManager::with_dir(target.clone())
        .export_key_with(&runner, POWER_KEY, "target")
        .await
        .unwrap();

    // 1. Junctioned backup directory.
    let link_dir = dir.path.join("link_backups");
    create_junction(&link_dir, &target);
    let link_mgr = RegBackupManager::with_dir(link_dir.clone());
    assert!(link_mgr.inspect_backups().is_err());
    assert!(matches!(
        link_mgr.verify_backup(&record.id),
        Err(RestoreError::Lookup(BackupLookupError::AnchorsUnreadable(
            _
        )))
    ));
    let _ = std::fs::remove_dir(&link_dir);

    // 2. Regular backup directory with a junction planted at `anchors.dat`.
    let planted_dir = dir.path.join("planted");
    std::fs::create_dir(&planted_dir).unwrap();
    let planted_hive = planted_dir.join(HIVE_FILE);
    create_junction(&planted_hive, &target);
    let planted_mgr = RegBackupManager::with_dir(planted_dir.clone());
    assert!(planted_mgr.inspect_backups().is_err());
    assert!(matches!(
        planted_mgr.verify_backup(&record.id),
        Err(RestoreError::Lookup(BackupLookupError::AnchorsUnreadable(
            _
        )))
    ));
    let _ = std::fs::remove_dir(&planted_hive);
}

const VALID_TEST_SDDL: &str =
    "O:S-1-5-21-2091588756-853301966-1173766114-1001D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

fn acl_snapshot(path: &str, sddl: &str) -> String {
    format!("# WinMedic ACL backup before non-recursive repair\n# Path: {path}\n\nSDDL={sddl}\n")
}

#[derive(Default)]
struct RecordingAclRestorer {
    calls: Mutex<Vec<(PathBuf, String)>>,
    fail_with: Mutex<Option<String>>,
}

impl RecordingAclRestorer {
    fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn calls(&self) -> Vec<(PathBuf, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn set_error(&self, err: Option<&str>) {
        *self.fail_with.lock().unwrap() = err.map(ToOwned::to_owned);
    }
}

impl FolderAclRestorer for RecordingAclRestorer {
    fn restore_sddl(&self, target_dir: &Path, sddl: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push((target_dir.to_path_buf(), sddl.to_string()));
        if let Some(err) = self.fail_with.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(())
    }
}

#[test]
fn zone_a_validate_backup_id_table_covers_all_kinds_and_rejects_unsafe_names() {
    let cases = [
        (
            "reg_lower",
            "reg_20261224_120000_power.reg",
            Some(BackupKind::Registry),
        ),
        ("reg_upper", "reg_1.REG", Some(BackupKind::Registry)),
        (
            "sddl_lower",
            "acl_system_root_20261224_120000.sddl.txt",
            Some(BackupKind::FolderPermissions),
        ),
        (
            "sddl_upper",
            "acl_windows_1.SDDL.TXT",
            Some(BackupKind::FolderPermissions),
        ),
        (
            "absent_lower",
            "reg_20261224_120000_blocked.absent.json",
            Some(BackupKind::AbsentRegistryKey),
        ),
        (
            "absent_upper",
            "reg_1.ABSENT.JSON",
            Some(BackupKind::AbsentRegistryKey),
        ),
        ("plain_txt_rejected", "a.txt", None),
        ("plain_json_rejected", "config.json", None),
        ("bare_reg_rejected", ".reg", None),
        ("bare_sddl_rejected", ".sddl.txt", None),
        ("bare_absent_rejected", ".absent.json", None),
        ("traversal_sddl", "../acl.sddl.txt", None),
        ("traversal_absent", r"..\a.absent.json", None),
        ("ads_sddl", "acl.sddl.txt:stream", None),
        ("ads_absent", "a.absent.json:stream", None),
        ("drive_prefix", r"C:\acl.sddl.txt", None),
        ("nul_byte", "acl\0.sddl.txt", None),
    ];
    for (case, id, expected_kind) in cases {
        let valid = validate_backup_id(id);
        assert_eq!(valid.is_ok(), expected_kind.is_some(), "case '{case}'");
        if valid.is_ok() {
            assert_eq!(
                BackupKind::infer_from_id(id),
                expected_kind,
                "case '{case}'"
            );
        }
    }
}

#[tokio::test]
async fn zone_a_folder_permissions_backup_anchoring_tamper_malformed_and_restore() {
    let dir = TempDir::new("zone_a_acl_backup");
    let backup_dir = dir.path.join("backups");
    let restorer = RecordingAclRestorer::shared();
    let mgr = RegBackupManager::with_dir(backup_dir.clone()).with_acl_restorer(restorer.clone());

    // 1. Table-driven invalid inputs must fail BEFORE writing any file or anchor.
    let invalid_saves = [
        (
            "relative_path",
            "Windows",
            acl_snapshot(r"C:\Windows", VALID_TEST_SDDL),
        ),
        (
            "traversal_path",
            r"C:\Windows\..\Temp",
            acl_snapshot(r"C:\Windows\..\Temp", VALID_TEST_SDDL),
        ),
        (
            "unc_path",
            r"\\server\share",
            acl_snapshot(r"\\server\share", VALID_TEST_SDDL),
        ),
        (
            "verbatim_path",
            r"\\?\C:\Windows",
            acl_snapshot(r"\\?\C:\Windows", VALID_TEST_SDDL),
        ),
        (
            "ads_colon",
            r"C:\Windows:ads",
            acl_snapshot(r"C:\Windows:ads", VALID_TEST_SDDL),
        ),
        (
            "missing_path_header",
            r"C:\Windows",
            format!("SDDL={VALID_TEST_SDDL}\n"),
        ),
        (
            "mismatched_path_header",
            r"C:\Windows",
            acl_snapshot(r"C:\Program Files", VALID_TEST_SDDL),
        ),
        (
            "missing_sddl",
            r"C:\Windows",
            "# Path: C:\\Windows\n".to_string(),
        ),
        (
            "duplicate_sddl",
            r"C:\Windows",
            format!("# Path: C:\\Windows\nSDDL={VALID_TEST_SDDL}\nSDDL={VALID_TEST_SDDL}\n"),
        ),
        (
            "malformed_sddl",
            r"C:\Windows",
            acl_snapshot(r"C:\Windows", "NOT-VALID-SDDL"),
        ),
        (
            "sacl_rejected",
            r"C:\Windows",
            acl_snapshot(r"C:\Windows", "O:BAD:(A;;FA;;;BA)S:(AU;FA;FA;;;WD)"),
        ),
    ];
    for (case, target, snapshot) in invalid_saves {
        assert!(
            mgr.save_folder_permissions_backup(Path::new(target), "win", "bad", &snapshot)
                .is_err(),
            "case '{case}' must be rejected"
        );
    }
    assert!(mgr.list_backups().is_empty());

    // 2. Valid snapshot is anchored, listed, verified, and restored via seam.
    let valid = mgr
        .save_folder_permissions_backup(
            Path::new(r"C:\Windows"),
            "windows",
            "Before repairing Windows folder permissions",
            &acl_snapshot(r"C:\Windows", VALID_TEST_SDDL),
        )
        .unwrap();
    assert_eq!(valid.kind, BackupKind::FolderPermissions);
    assert_eq!(valid.key_path, r"C:\Windows");
    assert_eq!(mgr.list_backups(), vec![valid.clone()]);

    let inspected = mgr.inspect_backups().unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(inspected[0].kind, BackupKind::FolderPermissions);
    assert_eq!(
        inspected[0].integrity_status,
        BackupIntegrityStatus::Verified
    );

    // Default sandbox manager (without mock restorer) is inert and refuses mutation.
    let runner = MockCommandRunner::new();
    let inert_mgr = RegBackupManager::with_dir(backup_dir.clone());
    assert!(matches!(
        inert_mgr.restore_backup_with(&runner, &valid.id).await,
        Err(RestoreError::ImportFailed { .. })
    ));

    // Injected restorer applies exact target and SDDL without touching reg.exe.
    let outcome = mgr.restore_backup_with(&runner, &valid.id).await.unwrap();
    assert_eq!(outcome.inspection.kind, BackupKind::FolderPermissions);
    assert_eq!(
        outcome.inspection.integrity_status,
        BackupIntegrityStatus::Verified
    );
    assert_eq!(
        restorer.calls(),
        vec![(PathBuf::from(r"C:\Windows"), VALID_TEST_SDDL.to_string())]
    );
    assert!(runner.executed().is_empty());

    // Restorer error surfaces as ImportFailed.
    restorer.set_error(Some("access denied"));
    assert!(matches!(
        mgr.restore_backup_with(&runner, &valid.id).await,
        Err(RestoreError::ImportFailed { .. })
    ));
    restorer.set_error(None);

    // 3. Tamper, unanchored stray file, missing file, kind/ext mismatch, untrusted anchor.
    let tampered = mgr
        .save_folder_permissions_backup(
            Path::new(r"C:\"),
            "system_root",
            "tampered acl",
            &acl_snapshot(r"C:\", VALID_TEST_SDDL),
        )
        .unwrap();
    std::fs::write(
        &tampered.file_path,
        acl_snapshot(r"C:\", "O:BAD:(A;OICI;FA;;;WD)"),
    )
    .unwrap();

    let missing = mgr
        .save_folder_permissions_backup(
            Path::new(r"C:\ProgramData"),
            "program_data",
            "missing acl",
            &acl_snapshot(r"C:\ProgramData", VALID_TEST_SDDL),
        )
        .unwrap();
    std::fs::remove_file(&missing.file_path).unwrap();

    let stray_id = "acl_stray_20261224_000000.sddl.txt";
    std::fs::write(
        backup_dir.join(stray_id),
        acl_snapshot(r"C:\Windows", VALID_TEST_SDDL),
    )
    .unwrap();

    // Anchor whose Kind disagrees with its filename extension (.reg vs FolderPermissions).
    let mismatch_id = "acl_mismatch.reg";
    let mismatch_bytes = acl_snapshot(r"C:\Windows", VALID_TEST_SDDL);
    std::fs::write(backup_dir.join(mismatch_id), &mismatch_bytes).unwrap();
    mgr.anchor(
        &BackupRecord {
            id: mismatch_id.to_string(),
            timestamp: "2026-12-24 12:00:00".to_string(),
            description: "mismatch".to_string(),
            key_path: r"C:\Windows".to_string(),
            file_path: backup_dir.join(mismatch_id).to_string_lossy().into_owned(),
            kind: BackupKind::FolderPermissions,
        },
        &sha256(mismatch_bytes.as_bytes()),
    )
    .unwrap();

    let before_calls = restorer.calls().len();
    type ErrCheck = fn(&RestoreError) -> bool;
    let rejection_cases: &[(&str, &str, ErrCheck)] = &[
        ("tampered_sha256", &tampered.id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::Sha256Mismatch,
                    ..
                }
            )
        }),
        ("missing_file", &missing.id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::FileMissing,
                    ..
                }
            )
        }),
        ("unanchored_stray", stray_id, |e| {
            matches!(
                e,
                RestoreError::Lookup(BackupLookupError::NotFound {
                    stray_file_present: true
                })
            )
        }),
        ("kind_ext_mismatch", mismatch_id, |e| {
            matches!(
                e,
                RestoreError::Verification {
                    failure: BackupVerificationFailure::ContentInvalid,
                    ..
                }
            )
        }),
    ];
    for (case, id, check) in rejection_cases {
        let err = mgr.restore_backup_with(&runner, id).await.unwrap_err();
        assert!(check(&err), "case '{case}': unexpected {err:?}");
    }
    assert_eq!(
        restorer.calls().len(),
        before_calls,
        "rejected backups must never invoke ACL restorer"
    );

    // Checked anchor & file ACL enforcement reject untrusted sandbox files.
    let checked = RegBackupManager::checked_at(backup_dir.clone());
    assert!(matches!(
        checked.verify_backup(&valid.id),
        Err(RestoreError::Verification {
            failure: BackupVerificationFailure::UntrustedAnchor,
            ..
        })
    ));
    let checked_file = RegBackupManager::checked_file_at(backup_dir);
    assert!(matches!(
        checked_file.verify_backup(&valid.id),
        Err(RestoreError::Verification {
            failure: BackupVerificationFailure::UnsafeOrUnreadable,
            ..
        })
    ));
}

#[tokio::test]
async fn zone_a_absent_key_backup_anchoring_tamper_malformed_and_restore_table() {
    const CLSID_A: &str = "{11111111-0000-0000-0000-000000000000}";
    const CLSID_B: &str = "{22222222-0000-0000-0000-000000000000}";
    const FOREIGN: &str = "{99999999-0000-0000-0000-000000000000}";
    let long_key = SHELL_EXTENSIONS_BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);

    let dir = TempDir::new("zone_a_absent_key");
    let backup_dir = dir.path.join("backups");
    let mgr = RegBackupManager::with_dir(backup_dir.clone());

    // 1. Table-driven invalid inputs rejected before writing.
    let invalid_cases: Vec<(&str, &str, Vec<String>, Option<&str>)> = vec![
        ("root_only_key", "HKLM", vec![CLSID_A.into()], None),
        ("unknown_hive", r"HKXX\Sub", vec![CLSID_A.into()], None),
        ("empty_subkey", r"HKLM\", vec![CLSID_A.into()], None),
        ("no_values", SHELL_EXTENSIONS_BLOCKED_KEY, vec![], None),
        (
            "empty_value_name",
            SHELL_EXTENSIONS_BLOCKED_KEY,
            vec!["".into()],
            None,
        ),
        (
            "duplicate_values_ci",
            SHELL_EXTENSIONS_BLOCKED_KEY,
            vec!["{aaaa}".into(), "{AAAA}".into()],
            None,
        ),
        (
            "empty_prefix",
            SHELL_EXTENSIONS_BLOCKED_KEY,
            vec![CLSID_A.into()],
            Some(""),
        ),
    ];
    for (case, key, vals, prefix) in invalid_cases {
        assert!(
            mgr.record_absent_key_backup(key, &vals, prefix, "bad")
                .is_err(),
            "case '{case}' must be rejected"
        );
    }
    assert!(mgr.list_backups().is_empty());

    // 2. Valid record is anchored, listed, and verified.
    let record = mgr
        .record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.to_string(), CLSID_B.to_string()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "Before blocking VISSHE.DLL",
        )
        .unwrap();
    assert_eq!(record.kind, BackupKind::AbsentRegistryKey);
    assert_eq!(record.key_path, SHELL_EXTENSIONS_BLOCKED_KEY);
    let inspected = mgr.inspect_backups().unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(inspected[0].kind, BackupKind::AbsentRegistryKey);
    assert_eq!(
        inspected[0].integrity_status,
        BackupIntegrityStatus::Verified
    );

    // 3. Tamper, malformed anchored JSON, and unanchored stray file rejection.
    let tampered = mgr
        .record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.to_string()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "tampered",
        )
        .unwrap();
    std::fs::write(&tampered.file_path, b"{\"version\":1}").unwrap();

    let bad_json_id = "reg_20261224_bad.absent.json";
    let bad_json = format!(
        "{{\"version\":99,\"key_path\":\"{}\",\"added_values\":[\"{CLSID_A}\"]}}",
        SHELL_EXTENSIONS_BLOCKED_KEY.replace('\\', r"\\")
    );
    std::fs::write(backup_dir.join(bad_json_id), &bad_json).unwrap();
    mgr.anchor(
        &BackupRecord {
            id: bad_json_id.to_string(),
            timestamp: "2026-12-24 12:00:00".to_string(),
            description: "bad schema".to_string(),
            key_path: SHELL_EXTENSIONS_BLOCKED_KEY.to_string(),
            file_path: backup_dir.join(bad_json_id).to_string_lossy().into_owned(),
            kind: BackupKind::AbsentRegistryKey,
        },
        &sha256(bad_json.as_bytes()),
    )
    .unwrap();

    let stray_id = "reg_stray.absent.json";
    std::fs::write(
        backup_dir.join(stray_id),
        std::fs::read(&record.file_path).unwrap(),
    )
    .unwrap();

    let noop_runner = MockCommandRunner::new();
    assert!(matches!(
        mgr.restore_backup_with(&noop_runner, &tampered.id).await,
        Err(RestoreError::Verification {
            failure: BackupVerificationFailure::Sha256Mismatch,
            ..
        })
    ));
    assert!(matches!(
        mgr.restore_backup_with(&noop_runner, bad_json_id).await,
        Err(RestoreError::Verification {
            failure: BackupVerificationFailure::ContentInvalid,
            ..
        })
    ));
    assert!(matches!(
        mgr.restore_backup_with(&noop_runner, stray_id).await,
        Err(RestoreError::Lookup(BackupLookupError::NotFound {
            stray_file_present: true
        }))
    ));
    assert!(noop_runner.executed().is_empty());

    // 4. Table-driven restore scenarios for AbsentRegistryKey.
    let only_ours = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}VISSHE.DLL\r\n    {CLSID_B}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}VISSHE.DLL\r\n\r\n"
    );
    let empty_key = format!("\r\n{long_key}\r\n\r\n");
    let with_foreign_before = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}VISSHE.DLL\r\n    {FOREIGN}    REG_SZ    Added by admin\r\n\r\n"
    );
    let with_foreign_after =
        format!("\r\n{long_key}\r\n    {FOREIGN}    REG_SZ    Added by admin\r\n\r\n");
    let with_subkey_before = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}VISSHE.DLL\r\n\r\n{long_key}\\CustomSub\r\n"
    );
    let with_subkey_after = format!("\r\n{long_key}\r\n\r\n{long_key}\\CustomSub\r\n");
    let admin_overwritten =
        format!("\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    Blocked by IT policy\r\n\r\n");

    struct AbsentRestoreCase<'a> {
        name: &'a str,
        initial_query: CmdOutput,
        after_delete_query: Option<CmdOutput>,
        val_delete_ok: bool,
        key_delete_ok: bool,
        expect_ok: bool,
        expected_deletes: Vec<String>,
    }

    let scenarios = [
        AbsentRestoreCase {
            name: "empty_after_delete_removes_key",
            initial_query: CmdOutput::ok(only_ours.clone()),
            after_delete_query: Some(CmdOutput::ok(empty_key.clone())),
            val_delete_ok: true,
            key_delete_ok: true,
            expect_ok: true,
            expected_deletes: vec![
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_A} /f"),
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_B} /f"),
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /f"),
            ],
        },
        AbsentRestoreCase {
            name: "unrelated_value_preserved_and_key_kept",
            initial_query: CmdOutput::ok(with_foreign_before),
            after_delete_query: Some(CmdOutput::ok(with_foreign_after)),
            val_delete_ok: true,
            key_delete_ok: true,
            expect_ok: true,
            expected_deletes: vec![format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_A} /f"
            )],
        },
        AbsentRestoreCase {
            name: "subkey_preserved_and_key_kept",
            initial_query: CmdOutput::ok(with_subkey_before),
            after_delete_query: Some(CmdOutput::ok(with_subkey_after)),
            val_delete_ok: true,
            key_delete_ok: true,
            expect_ok: true,
            expected_deletes: vec![format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_A} /f"
            )],
        },
        AbsentRestoreCase {
            name: "admin_overwritten_value_preserved_and_key_kept",
            initial_query: CmdOutput::ok(admin_overwritten.clone()),
            after_delete_query: Some(CmdOutput::ok(admin_overwritten)),
            val_delete_ok: true,
            key_delete_ok: true,
            expect_ok: true,
            expected_deletes: vec![],
        },
        AbsentRestoreCase {
            name: "already_absent_key_is_noop",
            initial_query: CmdOutput::failed(
                1,
                "ERROR: The system was unable to find the specified registry key.",
            ),
            after_delete_query: None,
            val_delete_ok: true,
            key_delete_ok: true,
            expect_ok: true,
            expected_deletes: vec![],
        },
        AbsentRestoreCase {
            name: "delete_value_failure_aborts_before_key_delete",
            initial_query: CmdOutput::ok(only_ours.clone()),
            after_delete_query: Some(CmdOutput::ok(empty_key.clone())),
            val_delete_ok: false,
            key_delete_ok: true,
            expect_ok: false,
            expected_deletes: vec![format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_A} /f"
            )],
        },
        AbsentRestoreCase {
            name: "delete_key_failure_reports_error",
            initial_query: CmdOutput::ok(only_ours),
            after_delete_query: Some(CmdOutput::ok(empty_key)),
            val_delete_ok: true,
            key_delete_ok: false,
            expect_ok: false,
            expected_deletes: vec![
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_A} /f"),
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_B} /f"),
                format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /f"),
            ],
        },
    ];

    for case in scenarios {
        let runner = MockCommandRunner::new();
        runner.add_response("reg.exe query", case.initial_query);
        if let Some(after) = case.after_delete_query {
            runner.add_response_after("reg.exe delete", "reg.exe query", after);
        }
        runner.add_response(
            "/v",
            if case.val_delete_ok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "ERROR: Access is denied.")
            },
        );
        runner.add_response(
            "reg.exe delete",
            if case.key_delete_ok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "ERROR: Access is denied.")
            },
        );

        let result = mgr.restore_backup_with(&runner, &record.id).await;
        assert_eq!(
            result.is_ok(),
            case.expect_ok,
            "case '{}': {result:?}",
            case.name
        );
        let deletes: Vec<String> = runner
            .executed()
            .into_iter()
            .filter(|cmd| cmd.starts_with("reg.exe delete"))
            .collect();
        assert_eq!(deletes, case.expected_deletes, "case '{}'", case.name);
    }
}

#[cfg(windows)]
#[tokio::test]
async fn zone_a_junction_rejection_and_temp_dir_win32_acl_restore() {
    let dir = TempDir::new("zone_a_acl_junction");
    let real_backups = dir.path.join("real_backups");
    std::fs::create_dir(&real_backups).unwrap();
    let link_backups = dir.path.join("link_backups");
    create_junction(&link_backups, &real_backups);

    // 1. Writing either new backup kind into a junctioned backup directory fails closed.
    let link_mgr = RegBackupManager::with_dir(link_backups.clone());
    assert!(
        link_mgr
            .save_folder_permissions_backup(
                Path::new(r"C:\Windows"),
                "win",
                "desc",
                &acl_snapshot(r"C:\Windows", VALID_TEST_SDDL),
            )
            .is_err()
    );
    assert!(
        link_mgr
            .record_absent_key_backup(
                SHELL_EXTENSIONS_BLOCKED_KEY,
                &["{11111111-0000-0000-0000-000000000000}".to_string()],
                Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
                "desc",
            )
            .is_err()
    );
    let _ = std::fs::remove_dir(&link_backups);

    // 2. Win32FolderAclRestorer rejects a junction target directory, applies a
    //    changed inheritable (OI)(CI) SDDL directly to target_dir in O(1)
    //    WITHOUT mutating child.txt on disk, and restores the original SDDL.
    let target_dir = dir.path.join("real_target");
    std::fs::create_dir(&target_dir).unwrap();
    let child_file = target_dir.join("child.txt");
    std::fs::write(&child_file, b"keep-my-dacl").unwrap();
    let target_link = dir.path.join("target_link");
    create_junction(&target_link, &target_dir);

    let inspected = acl::inspect_dir_security(&target_dir).unwrap();
    let owner_sid = inspected
        .owner
        .as_ref()
        .expect("temp dir should have owner")
        .sid
        .clone();
    let current_sddl = inspected.sddl.expect("temp dir should have SDDL");
    let child_raw_before = raw_kernel_sd_bytes(&child_file);
    let win32 = Win32FolderAclRestorer;

    assert!(
        win32.restore_sddl(&target_link, &current_sddl).is_err(),
        "Win32FolderAclRestorer must refuse a junction target"
    );
    let _ = std::fs::remove_dir(&target_link);

    // Apply a protected inheritable (OI)(CI) DACL adding Everyone (WD) read
    // onto target_dir; child.txt's raw kernel security descriptor must remain
    // byte-for-byte identical.
    let changed_sddl = format!(
        "O:{owner_sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{owner_sid})(A;OICI;FR;;;WD)"
    );
    win32
        .restore_sddl(&target_dir, &changed_sddl)
        .expect("Win32FolderAclRestorer should apply changed inheritable SDDL to temp dir");

    let target_after_change = acl::inspect_dir_security(&target_dir).unwrap();
    assert!(
        target_after_change
            .grants
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|g| g.grant.account.sid == "S-1-1-0"),
        "target_dir DACL should reflect the applied Everyone read grant"
    );
    assert_eq!(
        raw_kernel_sd_bytes(&child_file),
        child_raw_before,
        "non-recursive restore must not mutate child.txt's raw kernel security descriptor"
    );
    let child_after_change = acl::inspect_dir_security(&child_file).unwrap();
    assert!(
        !child_after_change
            .grants
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|g| g.grant.account.sid == "S-1-1-0"),
        "non-recursive restore must not propagate inheritable Everyone ACE to child.txt"
    );

    // Restore original SDDL cleanly and confirm child.txt is still byte-for-byte identical.
    win32
        .restore_sddl(&target_dir, &current_sddl)
        .expect("Win32FolderAclRestorer should restore original SDDL cleanly");
    let target_restored = acl::inspect_dir_security(&target_dir).unwrap();
    assert!(
        !target_restored
            .grants
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|g| g.grant.account.sid == "S-1-1-0"),
        "restoring original SDDL should remove the temporary Everyone grant"
    );
    assert_eq!(raw_kernel_sd_bytes(&child_file), child_raw_before);
}

#[cfg(windows)]
fn raw_kernel_sd_bytes(path: &Path) -> Vec<u8> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .expect("open path for raw kernel SD read");
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            info,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    assert!(needed > 0, "expected non-empty raw kernel SD length");
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            info,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    assert_ne!(
        ok,
        0,
        "GetKernelObjectSecurity failed: {}",
        std::io::Error::last_os_error()
    );
    buf.truncate(needed as usize);
    buf
}
