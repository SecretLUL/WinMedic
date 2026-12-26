use super::test_support::*;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;
use std::sync::Mutex;

const POWER_EXPORT: &[u8] =
    include_bytes!("../../tests/fixtures/files/reg_export_session_manager_power.bin");
const POWER_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_session_manager_power.bin");
const POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";
const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
const SDDL: &str =
    "O:S-1-5-21-2091588756-853301966-1173766114-1001D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const C_WIN: &str = r"C:\Windows";
const CLSID_A: &str = "{11111111-0000-0000-0000-000000000000}";
const CLSID_B: &str = "{22222222-0000-0000-0000-000000000000}";

fn power_and(extra: &str) -> Vec<u8> {
    utf16(&format!("{}{extra}", text_of(POWER_EXPORT)))
}
fn reg(export: &[u8]) -> MockCommandRunner {
    let r = MockCommandRunner::new();
    r.add_written_file("reg.exe export", 2, export);
    r.add_response("reg.exe export", CmdOutput::ok(""));
    r.add_response("reg.exe import", CmdOutput::ok(""));
    r
}
fn imported(r: &MockCommandRunner) -> bool {
    r.executed().iter().any(|c| c.starts_with("reg.exe import"))
}
fn acl_snap(path: &str, sddl: &str) -> String {
    format!("# WinMedic ACL backup\n# Path: {path}\n\nSDDL={sddl}\n")
}
fn is_ver(e: &RestoreError, want: BackupVerificationFailure) -> bool {
    matches!(e, RestoreError::Verification { failure, .. } if *failure == want)
}
fn status_of(items: &[BackupInspection], id: &str) -> Option<BackupIntegrityStatus> {
    items
        .iter()
        .find(|i| i.id == id)
        .map(|i| i.integrity_status)
}
fn deletes_of(r: &MockCommandRunner) -> Vec<String> {
    r.executed()
        .into_iter()
        .filter(|c| c.starts_with("reg.exe delete"))
        .collect()
}

#[cfg(windows)]
fn mkjunc(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
    let out = std::process::Command::new(cmd)
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success());
}

struct Meddling {
    export: Vec<u8>,
    worked: Mutex<Vec<String>>,
}
#[async_trait::async_trait]
impl CommandRunner for Meddling {
    async fn run(
        &self,
        _: &str,
        args: &[&str],
        _: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        let (file, ops): (&Path, &[&str]) = match args {
            ["export", _, f, ..] => {
                std::fs::write(f, &self.export).unwrap();
                (Path::new(f), &["rename_dir"])
            }
            ["import", f] => (Path::new(f), &["write", "delete", "rename", "rename_dir"]),
            _ => return Err(crate::utils::error::OpError::other(format!("{args:?}"))),
        };
        let dir = file.parent().unwrap();
        for op in ops {
            let ok = match *op {
                "write" => std::fs::OpenOptions::new().write(true).open(file).is_ok(),
                "delete" => std::fs::remove_file(file).is_ok(),
                "rename" => std::fs::rename(file, file.with_extension("moved")).is_ok(),
                _ => std::fs::rename(dir, dir.with_extension("moved")).is_ok(),
            };
            if ok {
                self.worked
                    .lock()
                    .unwrap()
                    .push(format!("{op}:{}", args[0]));
            }
        }
        Ok(CmdOutput::ok(""))
    }
    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        _: Option<tokio::sync::mpsc::Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, crate::utils::error::OpError> {
        self.run(p, a, t).await
    }
}

#[derive(Default)]
struct RecordingAclRestorer {
    calls: Mutex<Vec<(PathBuf, String)>>,
}
impl FolderAclRestorer for RecordingAclRestorer {
    fn restore_sddl(&self, dir: &Path, sddl: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push((dir.to_path_buf(), sddl.into()));
        Ok(())
    }
}

#[test]
fn check_contents_and_naming() {
    assert_eq!(check_contents(POWER_EXPORT, POWER_KEY), Ok(()));
    assert_eq!(
        check_contents(
            POWER_EXPORT,
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"
        ),
        Ok(())
    );
    let t = text_of(POWER_EXPORT);
    for bad in [
        power_and("[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n\"x\"=dword:1\r\n"),
        power_and(
            "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power]\r\n",
        ),
        utf16(&t.replace("CurrentControlSet", "ControlSet001")),
        t.as_bytes().to_vec(),
        POWER_EXPORT[..POWER_EXPORT.len() - 1].to_vec(),
        utf16(&t.replacen(REG_EXPORT_SIGNATURE, "REGEDIT4", 1)),
    ] {
        assert!(check_contents(&bad, POWER_KEY).is_err());
    }
    assert!(check_contents(POWER_EXPORT, "HKLM").is_err());

    let dir = TempDir::new("rb_naming");
    assert_eq!(free_name(dir.path(), "k", "reg"), "k.reg");
    std::fs::write(dir.join("k.reg"), b"1").unwrap();
    assert_eq!(free_name(dir.path(), "k", "reg"), "k_2.reg");
    let mgr = RegBackupManager::with_dir(dir.path().to_path_buf());
    let (a, b) = (
        mgr.save_copy("hosts", b"1").unwrap(),
        mgr.save_copy("hosts", b"2").unwrap(),
    );
    assert!(a != b && write_new(&a, b"3").is_err());
    let safe = sanitize_filename_part(r#"HKLM\B:A*D?Q"<>|"#, 120);
    assert!(!safe.contains([':', '*', '?', '"', '<', '>', '|', '\\']));

    let sub = dir.create_dir("pin_target");
    let moved = dir.join("pin_moved");
    let reserved = RegBackupManager::with_dir(sub.clone())
        .reserve_file_path("bcd_pin", "bak")
        .unwrap();
    assert!(reserved.path().ends_with("bcd_pin.bak"));
    assert!(std::fs::rename(&sub, &moved).is_err());
    let _path = reserved.into_path();
    assert!(std::fs::rename(&sub, &moved).is_ok());
}

#[tokio::test]
async fn export_restore_pinning_and_value_cut() {
    let dir = TempDir::new("rb_exp");
    let mgr = RegBackupManager::with_dir(dir.join("backups"));
    let r = reg(POWER_EXPORT);
    let rec = mgr.export_key_with(&r, POWER_KEY, "1").await.unwrap();
    mgr.restore_key_with(&r, &rec.file_path).await.unwrap();
    assert!(imported(&r));

    let beside = dir.join(&rec.id);
    std::fs::copy(&rec.file_path, &beside).unwrap();
    assert!(
        mgr.restore_key_with(&r, &beside.to_string_lossy())
            .await
            .is_err()
    );
    let inj_r = reg(&power_and(
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n\"x\"=dword:1\r\n",
    ));
    let inj = mgr.export_key_with(&inj_r, POWER_KEY, "i").await.unwrap();
    assert!(mgr.restore_key_with(&inj_r, &inj.file_path).await.is_err() && !imported(&inj_r));

    let med = Meddling {
        export: POWER_EXPORT.to_vec(),
        worked: Mutex::new(Vec::new()),
    };
    let pm = RegBackupManager::with_dir(dir.join("pin"));
    let prec = pm.export_key_with(&med, POWER_KEY, "t").await.unwrap();
    pm.restore_key_with(&med, &prec.file_path).await.unwrap();
    assert!(med.worked.lock().unwrap().is_empty());

    let keys = registry::parse_reg_query(&crate::utils::decode::decode_output(POWER_QUERY));
    let dw = dword_export(
        POWER_KEY,
        registry::find(&keys, POWER_KEY, "HiberbootEnabled").unwrap(),
    )
    .unwrap();
    assert_eq!(check_contents(&dw, POWER_KEY), Ok(()));
    assert_eq!(
        check_contents(
            &cut_value(POWER_EXPORT, POWER_KEY, "AcPolicy").unwrap(),
            POWER_KEY
        ),
        Ok(())
    );
    assert!(cut_value(POWER_EXPORT, POWER_KEY, "Missing").is_err());
    assert!(cut_value(b"bad", POWER_KEY, "AcPolicy").is_err());

    let split = crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
    ));
    let vr = MockCommandRunner::new();
    vr.add_response(
        "query HKLM\\SYSTEM\\CurrentControlSet\\Control /v SvcHostSplitThresholdInKB",
        CmdOutput::ok(split),
    );
    vr.add_response("reg.exe import", CmdOutput::ok(""));
    let vrec = mgr
        .export_value_with(&vr, CONTROL_KEY, "SvcHostSplitThresholdInKB", "d")
        .await
        .unwrap();
    mgr.restore_key_with(&vr, &vrec.file_path).await.unwrap();
}

#[tokio::test]
async fn zone_a_size_cap_verify_and_id_table() {
    for (id, want) in [
        ("reg_1.reg", Some(BackupKind::Registry)),
        ("acl_1.sddl.txt", Some(BackupKind::FolderPermissions)),
        ("reg_1.absent.json", Some(BackupKind::AbsentRegistryKey)),
        ("a.txt", None),
        ("../acl.sddl.txt", None),
        ("acl.sddl.txt:s", None),
        (r"C:\acl.sddl.txt", None),
    ] {
        assert_eq!(validate_backup_id(id).is_ok(), want.is_some(), "{id}");
    }

    let exact = POWER_EXPORT.len() as u64;
    let r = reg(POWER_EXPORT);
    let dir = TempDir::new("rb_verify");
    let bdir = dir.join("backups");
    let mgr = RegBackupManager::with_dir(bdir.clone());
    assert!(
        RegBackupManager::with_dir(bdir.clone())
            .with_max_bytes(exact - 1)
            .export_key_with(&r, POWER_KEY, "o")
            .await
            .is_err()
    );
    let valid = mgr.export_key_with(&r, POWER_KEY, "v").await.unwrap();
    let capped = RegBackupManager::with_dir(bdir.clone()).with_max_bytes(exact - 1);
    assert_eq!(
        capped.inspect_backups().unwrap()[0].integrity_status,
        BackupIntegrityStatus::Unreadable
    );
    assert!(is_ver(
        &capped.verify_backup(&valid.id).unwrap_err(),
        BackupVerificationFailure::UnsafeOrUnreadable
    ));

    let tampered = mgr.export_key_with(&r, POWER_KEY, "t").await.unwrap();
    std::fs::write(
        &tampered.file_path,
        utf16(&text_of(POWER_EXPORT).replace("dword:00000000", "dword:00000001")),
    )
    .unwrap();
    let wrong = mgr
        .export_key_with(
            &r,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            "w",
        )
        .await
        .unwrap();
    let missing = mgr.export_key_with(&r, POWER_KEY, "m").await.unwrap();
    std::fs::remove_file(&missing.file_path).unwrap();
    let stray = "reg_stray.reg";
    std::fs::write(bdir.join(stray), POWER_EXPORT).unwrap();

    let ins = mgr.inspect_backups().unwrap();
    assert_eq!(
        status_of(&ins, &valid.id),
        Some(BackupIntegrityStatus::Verified)
    );
    assert_eq!(
        status_of(&ins, &tampered.id),
        Some(BackupIntegrityStatus::Sha256Mismatch)
    );
    assert_eq!(
        status_of(&ins, &wrong.id),
        Some(BackupIntegrityStatus::ContentInvalid)
    );
    assert_eq!(
        status_of(&ins, &missing.id),
        Some(BackupIntegrityStatus::FileMissing)
    );
    assert!(is_ver(
        &mgr.verify_backup(&tampered.id).unwrap_err(),
        BackupVerificationFailure::Sha256Mismatch
    ));
    assert!(is_ver(
        &mgr.verify_backup(&wrong.id).unwrap_err(),
        BackupVerificationFailure::ContentInvalid
    ));
    assert!(is_ver(
        &mgr.verify_backup(&missing.id).unwrap_err(),
        BackupVerificationFailure::FileMissing
    ));
    assert!(is_ver(
        &RegBackupManager::checked_at(bdir)
            .verify_backup(&valid.id)
            .unwrap_err(),
        BackupVerificationFailure::UntrustedAnchor
    ));
}

#[cfg(windows)]
#[tokio::test]
async fn zone_a_acl_junctions_absent_key_and_non_recursive_restore() {
    let dir = TempDir::new("rb_acl_junc");
    let bdir = dir.join("backups");
    let restorer = Arc::new(RecordingAclRestorer::default());
    let mgr = RegBackupManager::with_dir(bdir.clone()).with_acl_restorer(restorer.clone());
    let r = reg(POWER_EXPORT);
    let victim = dir.create_dir("victim");
    let link = dir.join("link");
    mkjunc(&link, &victim);
    let lm = RegBackupManager::with_dir(link.clone());
    assert!(lm.export_key_with(&r, POWER_KEY, "t").await.is_err());
    assert!(lm.inspect_backups().is_err());
    let _ = std::fs::remove_dir(&link);

    assert!(
        mgr.save_folder_permissions_backup(
            Path::new(r"\\srv\s"),
            "w",
            "b",
            &acl_snap(r"\\srv\s", SDDL)
        )
        .is_err()
    );
    let valid = mgr
        .save_folder_permissions_backup(Path::new(C_WIN), "win", "d", &acl_snap(C_WIN, SDDL))
        .unwrap();
    let noop = MockCommandRunner::new();
    assert_eq!(
        mgr.restore_backup_with(&noop, &valid.id)
            .await
            .unwrap()
            .inspection
            .integrity_status,
        BackupIntegrityStatus::Verified
    );
    assert_eq!(
        *restorer.calls.lock().unwrap(),
        vec![(PathBuf::from(C_WIN), SDDL.into())]
    );

    let rec = mgr
        .record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.into(), CLSID_B.into()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "d",
        )
        .unwrap();
    let lk = SHELL_EXTENSIONS_BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    let ours = format!(
        "\r\n{lk}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n    {CLSID_B}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n\r\n"
    );
    let ar = MockCommandRunner::new();
    ar.add_response("reg.exe query", CmdOutput::ok(ours));
    ar.add_response_after(
        "reg.exe delete",
        "reg.exe query",
        CmdOutput::ok(format!("\r\n{lk}\r\n\r\n")),
    );
    ar.add_response("reg.exe delete", CmdOutput::ok(""));
    mgr.restore_backup_with(&ar, &rec.id).await.unwrap();
    assert_eq!(deletes_of(&ar).len(), 3);

    // Win32 ACL restore is non-recursive and rejects junctions.
    let target = dir.create_dir("target");
    let child = target.join("child.txt");
    std::fs::write(&child, b"keep").unwrap();
    let jlink = dir.join("jlink");
    mkjunc(&jlink, &target);
    let ins = acl::inspect_dir_security(&target).unwrap();
    let (owner, orig) = (ins.owner.as_ref().unwrap().sid.clone(), ins.sddl.unwrap());
    let w32 = Win32FolderAclRestorer;
    assert!(w32.restore_sddl(&jlink, &orig).is_err());
    let _ = std::fs::remove_dir(&jlink);
    let changed = format!(
        "O:{owner}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{owner})(A;OICI;FR;;;WD)"
    );
    w32.restore_sddl(&target, &changed).unwrap();
    let has_wd = |p: &Path| {
        acl::inspect_dir_security(p)
            .unwrap()
            .grants
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|g| g.grant.account.sid == "S-1-1-0")
    };
    assert!(has_wd(&target) && !has_wd(&child));
    w32.restore_sddl(&target, &orig).unwrap();
    assert!(!has_wd(&target));
}
