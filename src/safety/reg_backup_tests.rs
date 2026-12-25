use super::test_support::*;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;
use std::sync::Mutex;

const POWER_EXPORT: &[u8] =
    include_bytes!("../../tests/fixtures/files/reg_export_session_manager_power.bin");
const POWER_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_session_manager_power.bin");
const ICD_QUERY: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_display_opengl_driver_name.bin");
const POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";
const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
const ICD: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\u0203304.inf_amd64_a6e5a337568ce3f0\B026373\atig6pxx.dll";
const ICD_WOW: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\u0203304.inf_amd64_a6e5a337568ce3f0\B026373\atiglpxx.dll";
const SDDL: &str =
    "O:S-1-5-21-2091588756-853301966-1173766114-1001D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const C_WIN: &str = r"C:\Windows";
const CLSID_A: &str = "{11111111-0000-0000-0000-000000000000}";
const CLSID_B: &str = "{22222222-0000-0000-0000-000000000000}";

type ErrCheck = fn(&RestoreError) -> bool;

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

fn resolved(p: &str) -> String {
    acl::plain(&std::fs::canonicalize(p).unwrap())
        .to_string_lossy()
        .into_owned()
}

fn split_query() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/reg_query_svchost_split_threshold.bin"
    ))
    .replace("0x380000", "0x2000000")
}

fn icd_query(path: &str) -> CmdOutput {
    CmdOutput::ok(crate::utils::decode::decode_output(ICD_QUERY).replace(ICD, path))
}

fn acl_snap(path: &str, sddl: &str) -> String {
    format!("# WinMedic ACL backup\n# Path: {path}\n\nSDDL={sddl}\n")
}

fn anchor_raw(
    mgr: &RegBackupManager,
    dir: &Path,
    id: &str,
    ts: &str,
    key: &str,
    kind: BackupKind,
    bytes: &[u8],
) {
    let rec = BackupRecord {
        id: id.into(),
        timestamp: ts.into(),
        description: id.into(),
        key_path: key.into(),
        file_path: dir.join(id).to_string_lossy().into_owned(),
        kind,
    };
    mgr.anchor(&rec, &sha256(bytes)).unwrap();
}

fn is_ver_fail(e: &RestoreError, want: BackupVerificationFailure) -> bool {
    matches!(e, RestoreError::Verification { failure, .. } if *failure == want)
}

fn is_not_found(e: &RestoreError, stray: bool) -> bool {
    matches!(e, RestoreError::Lookup(BackupLookupError::NotFound { stray_file_present }) if *stray_file_present == stray)
}

fn is_anchors_unreadable(e: &RestoreError) -> bool {
    matches!(
        e,
        RestoreError::Lookup(BackupLookupError::AnchorsUnreadable(_))
    )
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
fn create_junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

struct Meddling {
    export: Vec<u8>,
    worked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl CommandRunner for Meddling {
    async fn run(&self, _: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
        let (file, ops): (&Path, &[&str]) = match args {
            ["export", _, f, ..] => {
                std::fs::write(f, &self.export).unwrap();
                (Path::new(f), &["rename_dir"])
            }
            ["import", f] => (Path::new(f), &["write", "delete", "rename", "rename_dir"]),
            _ => return Err(format!("unexpected args: {args:?}")),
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
    ) -> Result<CmdOutput, String> {
        self.run(p, a, t).await
    }
}

#[derive(Default)]
struct RecordingAclRestorer {
    calls: Mutex<Vec<(PathBuf, String)>>,
    fail: Mutex<Option<String>>,
}

impl FolderAclRestorer for RecordingAclRestorer {
    fn restore_sddl(&self, dir: &Path, sddl: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push((dir.to_path_buf(), sddl.into()));
        self.fail.lock().unwrap().clone().map_or(Ok(()), Err)
    }
}

#[test]
fn check_contents_table() {
    let below = power_and(
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\PowerSettings]\r\n\"x\"=dword:00000001\r\n\r\n",
    );
    for (k, bytes) in [
        (POWER_KEY, POWER_EXPORT),
        (
            r"HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\Power\",
            POWER_EXPORT,
        ),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
            POWER_EXPORT,
        ),
        (POWER_KEY, below.as_slice()),
    ] {
        assert_eq!(check_contents(bytes, k), Ok(()), "{k}");
    }
    let t = text_of(POWER_EXPORT);
    let bad = [
        (
            "other_key",
            power_and(
                "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"x\"=\"C:\\\\x.exe\"\r\n\r\n",
            ),
        ),
        (
            "prefix",
            power_and(
                "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\PowerX]\r\n",
            ),
        ),
        (
            "delete",
            power_and(
                "[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power]\r\n",
            ),
        ),
        (
            "lone_cr",
            utf16(&format!(
                "{}\r[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n",
                t.trim_end()
            )),
        ),
        (
            "indented",
            power_and("  [HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n"),
        ),
        (
            "controlset001",
            utf16(&t.replace("CurrentControlSet", "ControlSet001")),
        ),
        ("utf8", t.as_bytes().to_vec()),
        ("trunc", POWER_EXPORT[..POWER_EXPORT.len() - 1].to_vec()),
        ("no_sig", utf16(&t.replacen(REG_EXPORT_SIGNATURE, "", 1))),
        (
            "regedit4",
            utf16(&t.replacen(REG_EXPORT_SIGNATURE, "REGEDIT4", 1)),
        ),
        (
            "pre_val",
            utf16(&t.replacen("\r\n\r\n[", "\r\n\r\n\"x\"=dword:00000001\r\n[", 1)),
        ),
        (
            "nul",
            utf16(&t.replacen("\"AcPolicy\"", "\"Ac\0Policy\"", 1)),
        ),
    ];
    for (case, bytes) in bad {
        assert!(check_contents(&bytes, POWER_KEY).is_err(), "{case}");
    }
    assert!(check_contents(POWER_EXPORT, "HKLM").is_err());
}

#[test]
fn defaults_naming_ordering_and_sanitize() {
    let real = default_backup_dir();
    assert!(real.is_absolute() && real.ends_with(r"WinMedic\backups"));
    let rm = RegBackupManager::new();
    assert!(rm.checked && rm.hive.is_none());
    assert!(rm.create_anchors().is_err() && rm.open_anchors().unwrap().is_none());

    let dir = TempDir::new("naming");
    let lazy = dir.join("absent");
    let lm = RegBackupManager::with_dir(lazy.join("backups"));
    assert!(!lm.checked && lm.hive.is_some() && lm.list_backups().is_empty() && !lazy.exists());

    let mgr = RegBackupManager::with_dir(dir.path().to_path_buf());
    assert_eq!(free_name(dir.path(), "k", "reg"), "k.reg");
    std::fs::write(dir.join("k.reg"), b"1").unwrap();
    assert_eq!(free_name(dir.path(), "k", "reg"), "k_2.reg");
    std::fs::write(dir.join("k_2.reg"), b"2").unwrap();
    assert_eq!(free_name(dir.path(), "k", "reg"), "k_3.reg");
    for base in ["hosts_1.bak", "hosts"] {
        let (one, two) = (
            mgr.save_copy(base, b"1").unwrap(),
            mgr.save_copy(base, b"2").unwrap(),
        );
        assert!(one != two && write_new(&one, b"3").is_err());
        assert_eq!(
            (std::fs::read(&one).unwrap(), std::fs::read(&two).unwrap()),
            (b"1".to_vec(), b"2".to_vec())
        );
    }

    let odir = TempDir::new("order");
    let om = RegBackupManager::with_dir(odir.path().to_path_buf());
    for (id, ts) in [
        ("reg_b.reg", "2026-10-09 08:00:00"),
        ("reg_c.reg", "2026-10-08 12:00:00"),
        ("reg_a.reg", "2026-10-09 08:00:00"),
    ] {
        anchor_raw(
            &om,
            odir.path(),
            id,
            ts,
            POWER_KEY,
            BackupKind::Registry,
            POWER_EXPORT,
        );
    }
    let ids: Vec<_> = om.list_backups().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, ["reg_c.reg", "reg_a.reg", "reg_b.reg"]);

    let safe = sanitize_filename_part(r#"HKLM\Bad:ADS*Name?With"Q<A>|P\x07"#, 120);
    assert!(!safe.contains([':', '*', '?', '"', '<', '>', '|', '\\', '/']));
    assert!(safe.chars().all(|c| !c.is_control()));
    let a = sanitize_filename_part(&format!(r"HKLM\{}\A", "Sub_".repeat(45)), 120);
    let b = sanitize_filename_part(&format!(r"HKLM\{}\B", "Sub_".repeat(45)), 120);
    assert!(a.len() <= 120 && b.len() <= 120 && a != b);
}

#[tokio::test]
async fn export_restore_pinning_and_failure_paths() {
    let dir = TempDir::new("exp_rest");
    let mgr = RegBackupManager::with_dir(dir.join("backups"));
    let r = reg(POWER_EXPORT);
    let first = mgr.export_key_with(&r, POWER_KEY, "1").await.unwrap();
    let second = mgr.export_key_with(&r, POWER_KEY, "2").await.unwrap();
    assert!(first.id != second.id && std::fs::read(&first.file_path).unwrap() == POWER_EXPORT);
    assert_eq!(
        RegBackupManager::with_dir(dir.join("backups"))
            .list_backups()
            .len(),
        2
    );

    mgr.restore_key_with(&r, &first.file_path).await.unwrap();
    assert_eq!(
        r.executed().last(),
        Some(&format!("reg.exe import {}", resolved(&first.file_path)))
    );

    let beside = dir.join(&first.id);
    std::fs::copy(&first.file_path, &beside).unwrap();
    for p in [beside, dir.join("backups").join("..").join(&first.id)] {
        assert!(
            mgr.restore_key_with(&r, &p.to_string_lossy())
                .await
                .is_err()
        );
    }
    mgr.create_anchors()
        .unwrap()
        .delete_subkey(&second.id)
        .unwrap();
    assert!(mgr.restore_key_with(&r, &second.file_path).await.is_err());

    let em = RegBackupManager::with_dir(TempDir::new("empty").path().to_path_buf());
    assert!(
        em.export_key_with(&MockCommandRunner::with_default_success(), POWER_KEY, "t")
            .await
            .is_err()
    );
    let fail = MockCommandRunner::new();
    fail.add_response("reg.exe", CmdOutput::failed(1, "denied"));
    assert!(
        em.export_key_with(&fail, POWER_KEY, "t").await.is_err() && em.list_backups().is_empty()
    );
    assert!(mgr.restore_key_with(&fail, &first.file_path).await.is_err());

    let inj_r = reg(&power_and(
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\X]\r\n\"x\"=dword:00000001\r\n",
    ));
    let inj_m = RegBackupManager::with_dir(TempDir::new("inj").path().to_path_buf());
    let inj = inj_m.export_key_with(&inj_r, POWER_KEY, "t").await.unwrap();
    assert!(
        inj_m
            .restore_key_with(&inj_r, &inj.file_path)
            .await
            .is_err()
            && !imported(&inj_r)
    );

    let med = Meddling {
        export: POWER_EXPORT.to_vec(),
        worked: Mutex::new(Vec::new()),
    };
    let pm = RegBackupManager::with_dir(TempDir::new("pin").join("backups"));
    let prec = pm.export_key_with(&med, POWER_KEY, "t").await.unwrap();
    pm.restore_key_with(&med, &prec.file_path).await.unwrap();
    assert!(med.worked.lock().unwrap().is_empty());

    let dw = pm
        .backup_dword_value(
            r"HKCU\SOFTWARE\Policies\System",
            "DisableRegistryTools",
            2,
            "d",
        )
        .unwrap();
    assert!(
        reg_export_text(&std::fs::read(&dw.file_path).unwrap())
            .unwrap()
            .contains("\"DisableRegistryTools\"=dword:00000002")
    );
    pm.restore_key_with(&r, &dw.file_path).await.unwrap();
}

#[test]
fn value_cutting_formatting_and_unicode() {
    let export = text_of(POWER_EXPORT);
    let keys = registry::parse_reg_query(&crate::utils::decode::decode_output(POWER_QUERY));
    for name in [
        "HBFlagsSwitch",
        "HiberbootEnabled",
        "SleepStudyDeviceAccountingLevel",
        "WatchdogResumeTimeout",
        "WatchdogSleepTimeout",
        "TotalResumeTime",
    ] {
        let written = text_of(
            &dword_export(POWER_KEY, registry::find(&keys, POWER_KEY, name).unwrap()).unwrap(),
        );
        let mut lines = written.lines().filter(|l| !l.is_empty());
        assert_eq!(lines.next(), Some(REG_EXPORT_SIGNATURE));
        assert!(
            lines.all(|l| export.lines().any(|real| real == l)),
            "{name}"
        );
    }
    for (bytes, key, names) in [
        (
            POWER_EXPORT,
            POWER_KEY,
            &[
                "AcPolicy",
                "HiberbootEnabled",
                "KernelPagesWritten",
                "SystemPowerPolicy",
            ][..],
        ),
        (
            DISPLAY_EXPORT,
            DISPLAY_KEY,
            &[
                "DriverDesc",
                "LDA_ChainDescriptor",
                "AMDKMPFD",
                "Adaptive De-interlacing",
                "OpenGLDriverName",
                "OpenGLDriverNameWow",
                "UserModeDriverName",
            ][..],
        ),
    ] {
        let text = text_of(bytes);
        let hdr = text.split("\r\n").find(|l| l.starts_with('[')).unwrap();
        for name in names {
            let cut = cut_value(bytes, key, name).unwrap();
            assert_eq!(
                text_of(&cut),
                format!(
                    "{REG_EXPORT_SIGNATURE}\r\n\r\n{hdr}\r\n{}\r\n\r\n",
                    value_lines(&text, name)
                )
            );
            assert_eq!(check_contents(&cut, key), Ok(()));
        }
    }
    assert!(cut_value(POWER_EXPORT, POWER_KEY, "hiberbootenabled").is_ok());
    let below = power_and(
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\PowerSettings]\r\n\"Extra\"=dword:00000001\r\n\r\n",
    );
    assert!(cut_value(&below, POWER_KEY, "Extra").is_err());
    assert!(cut_value(&below, &format!("{POWER_KEY}\\PowerSettings"), "Extra").is_ok());
    assert!(cut_value(POWER_EXPORT, POWER_KEY, "Missing").is_err());
    assert!(cut_value(DISPLAY_EXPORT, DISPLAY_KEY, "KMD_ACR_State").is_err());
    assert!(
        cut_value(
            DISPLAY_EXPORT,
            &format!("{DISPLAY_KEY}\\ACR"),
            "KMD_ACR_State"
        )
        .is_ok()
    );
    for (n, p) in [("OpenGLDriverName", ICD), ("OpenGLDriverNameWow", ICD_WOW)] {
        assert_eq!(
            hex7_lines(&format!("\"{n}\"=hex(7):"), p),
            value_lines(&text_of(DISPLAY_EXPORT), n)
        );
        assert_eq!(with_path(DISPLAY_EXPORT, n, p), DISPLAY_EXPORT);
    }
    for bad in [
        "\"T\"=\"C:\\\\a\r\nb\"\r\n",
        "\"T\"=\"C:\\\\a\\\"\r\n",
        "\"T\"=hex(7):43,00,\\\r\n\r\n",
    ] {
        assert!(cut_value(&power_and(bad), POWER_KEY, "T").is_err());
    }
    assert!(cut_value(&power_and("\"T\"=\"C:\\\\a\\\\\"\r\n"), POWER_KEY, "T").is_ok());
    assert!(cut_value(b"no UTF-16", POWER_KEY, "AcPolicy").is_err());

    #[cfg(windows)]
    {
        let dir = TempDir::new("unicode");
        let root = RegKey::load_app_key(dir.join("u.dat"), false).unwrap();
        let (k, _) = root.create_subkey("Drivers").unwrap();
        let uname =
            "C:\\Users\\\u{0141}ukasz\\\u{041a}\u{0438}\u{0440}\\\u{65e5}\u{672c}\\icd.json";
        k.set_value(uname, &0u32).unwrap();
        let val = registry::read_value_from_regkey(&k, uname)
            .unwrap()
            .unwrap();
        assert_eq!(
            (val.name.as_str(), val.kind.as_str(), val.number()),
            (uname, "REG_DWORD", Some(0))
        );
        let vk = r"HKLM\SOFTWARE\Khronos\Vulkan\Drivers";
        let bytes = dword_export(vk, &val).unwrap();
        assert_eq!(check_contents(&bytes, vk), Ok(()));
        assert_eq!(
            reg_export_text(&cut_value(&bytes, vk, uname).unwrap()).unwrap(),
            reg_export_text(&bytes).unwrap()
        );
        assert_eq!(registry::read_value_from_regkey(&k, "Nope").unwrap(), None);
        let tr = reg_export_bytes(
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Test]\r\n\"\u{0130}cd\"=\"ok\"\r\n\r\n",
        );
        assert!(
            reg_export_text(&cut_value(&tr, r"HKLM\SOFTWARE\Test", "i\u{0307}cd").unwrap())
                .unwrap()
                .contains("\"\u{0130}cd\"=\"ok\"")
        );
    }
}

#[tokio::test]
async fn value_backup_export_refusals_and_unblock() {
    let dir = TempDir::new("val_bk");
    let mgr = RegBackupManager::with_dir(dir.path().to_path_buf());
    let r = MockCommandRunner::new();
    r.add_response(
        "query HKLM\\SYSTEM\\CurrentControlSet\\Control /v SvcHostSplitThresholdInKB",
        CmdOutput::ok(split_query()),
    );
    r.add_response("reg.exe import", CmdOutput::ok(""));
    let rec = mgr
        .export_value_with(&r, CONTROL_KEY, "SvcHostSplitThresholdInKB", "d")
        .await
        .unwrap();
    assert!(
        text_of(&std::fs::read(&rec.file_path).unwrap())
            .contains("\"SvcHostSplitThresholdInKB\"=dword:02000000")
    );
    mgr.restore_key_with(&r, &rec.file_path).await.unwrap();

    let tdir = TempDir::new("txt_val");
    let tm = RegBackupManager::with_dir(tdir.path().to_path_buf());
    let tr = reg(DISPLAY_EXPORT);
    tr.add_response(
        "/v OpenGLDriverName",
        icd_query(&ICD.replace("B026373", "B0?6373")),
    );
    let trec = tm
        .export_value_with(&tr, DISPLAY_KEY, "OpenGLDriverName", "d")
        .await
        .unwrap();
    assert!(
        text_of(&std::fs::read(&trec.file_path).unwrap())
            .contains(&value_lines(&text_of(DISPLAY_EXPORT), "OpenGLDriverName"))
    );
    assert!(!std::fs::read_dir(tdir.path()).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("export_")
    }));
    tm.restore_key_with(&tr, &trec.file_path).await.unwrap();

    let text = text_of(DISPLAY_EXPORT);
    let no_icd = utf16(&text.replacen(
        &format!("{}\r\n", value_lines(&text, "OpenGLDriverName")),
        "",
        1,
    ));
    for (exp, ans) in [
        (
            DISPLAY_EXPORT.to_vec(),
            CmdOutput::with_output(1, "", "denied"),
        ),
        (no_icd, CmdOutput::ok("")),
        (b"no UTF-16".to_vec(), CmdOutput::ok("")),
    ] {
        let rd = TempDir::new("txt_ref");
        let rm = RegBackupManager::with_dir(rd.path().to_path_buf());
        let rr = MockCommandRunner::new();
        rr.add_response("/v OpenGLDriverName", icd_query(ICD));
        rr.add_written_file("reg.exe export", 2, exp);
        rr.add_response("reg.exe export", ans);
        assert!(
            rm.export_value_with(&rr, DISPLAY_KEY, "OpenGLDriverName", "t")
                .await
                .is_err()
        );
        assert!(rm.list_backups().is_empty() && std::fs::read_dir(rd.path()).unwrap().count() == 0);
    }

    let vd = TempDir::new("val_ref");
    let vm = RegBackupManager::with_dir(vd.path().to_path_buf());
    let vr = MockCommandRunner::new();
    vr.add_response("/v Missing", CmdOutput::with_output(1, "\r\n\r\n", "ERR"));
    vr.add_response("/v Binary", CmdOutput::ok("\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\r\n    Binary    REG_BINARY    0100\r\n\r\n"));
    vr.add_response("/v Wide", CmdOutput::ok("\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\r\n    Wide    REG_QWORD    0x1\r\n\r\n"));
    for n in ["Missing", "Binary", "Wide", "Unanswered"] {
        assert!(
            vm.export_value_with(&vr, CONTROL_KEY, n, "t")
                .await
                .is_err(),
            "{n}"
        );
    }
    let cd = TempDir::new("val_chk");
    assert!(
        RegBackupManager::checked_at(cd.path().to_path_buf())
            .export_value_with(&r, CONTROL_KEY, "SvcHostSplitThresholdInKB", "t")
            .await
            .is_err()
    );

    // Undoing a shell extension block deletes only WinMedic-added values.
    let long_key = SHELL_EXTENSIONS_BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    let exp = reg_export_bytes(&format!(
        "{REG_EXPORT_SIGNATURE}\r\n\r\n[{long_key}]\r\n\"{CLSID_A}\"=\"{SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\"\r\n\r\n"
    ));
    let now = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}OLD.DLL\r\n    {CLSID_B}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}NEW.DLL\r\n    {{33333333-0000-0000-0000-000000000000}}    REG_SZ    \r\n\r\n"
    );
    for ok in [true, false] {
        let ud = TempDir::new("unblock");
        let um = RegBackupManager::with_dir(ud.join("backups"));
        let ur = reg(&exp);
        ur.add_response("reg.exe query", CmdOutput::ok(now.clone()));
        ur.add_response(
            "reg.exe delete",
            if ok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "denied")
            },
        );
        let rec = um
            .export_key_with(&ur, SHELL_EXTENSIONS_BLOCKED_KEY, "d")
            .await
            .unwrap();
        assert_eq!(um.restore_key_with(&ur, &rec.file_path).await.is_ok(), ok);
        assert_eq!(
            deletes_of(&ur),
            [format!(
                "reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {CLSID_B} /f"
            )]
        );
    }
}

#[tokio::test]
async fn zone_a_size_cap_and_verify_contracts() {
    assert_eq!(
        (
            MAX_REG_BACKUP_BYTES,
            RegBackupManager::new().max_backup_bytes
        ),
        (64 * 1024 * 1024, MAX_REG_BACKUP_BYTES)
    );
    let exact = POWER_EXPORT.len() as u64;
    let r = reg(POWER_EXPORT);
    assert!(
        RegBackupManager::with_dir(TempDir::new("cap_exp").path().to_path_buf())
            .with_max_bytes(exact - 1)
            .export_key_with(&r, POWER_KEY, "o")
            .await
            .is_err()
    );

    let dir = TempDir::new("zone_a_c");
    let bdir = dir.join("backups");
    let mgr = RegBackupManager::with_dir(bdir.clone());
    let valid = mgr.export_key_with(&r, POWER_KEY, "v").await.unwrap();
    for (cap, ok) in [(exact, true), (exact - 1, false)] {
        let cm = RegBackupManager::with_dir(bdir.clone()).with_max_bytes(cap);
        let ir = reg(POWER_EXPORT);
        let st = cm.inspect_backups().unwrap()[0].integrity_status;
        if ok {
            assert_eq!(st, BackupIntegrityStatus::Verified);
            assert!(
                cm.verify_backup(&valid.id).is_ok()
                    && cm.restore_backup_with(&ir, &valid.id).await.is_ok()
                    && imported(&ir)
            );
        } else {
            assert_eq!(st, BackupIntegrityStatus::Unreadable);
            assert!(is_ver_fail(
                &cm.verify_backup(&valid.id).unwrap_err(),
                BackupVerificationFailure::UnsafeOrUnreadable
            ));
            assert!(
                is_ver_fail(
                    &cm.restore_backup_with(&ir, &valid.id).await.unwrap_err(),
                    BackupVerificationFailure::UnsafeOrUnreadable
                ) && !imported(&ir)
            );
        }
    }

    let tampered = mgr.export_key_with(&r, POWER_KEY, "t").await.unwrap();
    std::fs::write(
        &tampered.file_path,
        utf16(&text_of(POWER_EXPORT).replace(
            "\"HiberbootEnabled\"=dword:00000000",
            "\"HiberbootEnabled\"=dword:00000001",
        )),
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
    let stray = "reg_20261220_000000_stray.reg";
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
    assert_eq!(status_of(&ins, stray), None);

    let checks: &[(&str, ErrCheck)] = &[
        ("../escape.reg", |e| {
            matches!(e, RestoreError::Lookup(BackupLookupError::InvalidId(_)))
        }),
        ("reg_unknown.reg", |e| is_not_found(e, false)),
        (stray, |e| is_not_found(e, true)),
        (&tampered.id, |e| {
            is_ver_fail(e, BackupVerificationFailure::Sha256Mismatch)
        }),
        (&wrong.id, |e| {
            is_ver_fail(e, BackupVerificationFailure::ContentInvalid)
        }),
        (&missing.id, |e| {
            is_ver_fail(e, BackupVerificationFailure::FileMissing)
        }),
    ];
    for (id, chk) in checks {
        assert!(chk(&mgr.verify_backup(id).unwrap_err()), "{id}");
    }
    assert!(is_ver_fail(
        &RegBackupManager::checked_at(bdir)
            .verify_backup(&valid.id)
            .unwrap_err(),
        BackupVerificationFailure::UntrustedAnchor
    ));
    let med = Meddling {
        export: POWER_EXPORT.to_vec(),
        worked: Mutex::new(Vec::new()),
    };
    let out = mgr.restore_backup_with(&med, &valid.id).await.unwrap();
    assert_eq!(
        out.inspection.integrity_status,
        BackupIntegrityStatus::Verified
    );
    assert!(med.worked.lock().unwrap().is_empty());
}

#[cfg(windows)]
#[tokio::test]
async fn zone_a_acl_checks_and_junction_rejections() {
    let dir = TempDir::new("chk_acl");
    let r = reg(POWER_EXPORT);
    let backups = dir.create_dir("WinMedic").join("backups");
    assert!(
        RegBackupManager::checked_at(backups.clone())
            .export_key_with(&r, POWER_KEY, "t")
            .await
            .is_err()
    );
    assert!(!backups.exists() && r.executed().is_empty());
    let flat = dir.create_dir("flat");
    let fm = RegBackupManager::checked_at(flat.clone());
    assert!(
        fm.export_key_with(&r, POWER_KEY, "t").await.is_err()
            && fm.save_copy("h.bak", b"x").is_err()
    );
    assert_eq!(std::fs::read_dir(&flat).unwrap().count(), 0);

    let wd = dir.create_dir("file_acl");
    let rec = RegBackupManager::with_dir(wd.clone())
        .export_key_with(&r, POWER_KEY, "t")
        .await
        .unwrap();
    let cf = RegBackupManager::checked_file_at(wd);
    assert_eq!(
        cf.inspect_backups().unwrap()[0].integrity_status,
        BackupIntegrityStatus::Unreadable
    );
    assert!(is_ver_fail(
        &cf.verify_backup(&rec.id).unwrap_err(),
        BackupVerificationFailure::UnsafeOrUnreadable
    ));
    let ir = reg(POWER_EXPORT);
    assert!(is_ver_fail(
        &cf.restore_backup_with(&ir, &rec.id).await.unwrap_err(),
        BackupVerificationFailure::UnsafeOrUnreadable
    ));
    assert!(cf.restore_key_with(&ir, &rec.file_path).await.is_err() && !imported(&ir));

    let victim = dir.create_dir("victim");
    let link = dir.join("link_b");
    create_junction(&link, &victim);
    let lm = RegBackupManager::with_dir(link.clone());
    assert!(lm.export_key_with(&r, POWER_KEY, "t").await.is_err());
    assert!(
        lm.save_folder_permissions_backup(Path::new(C_WIN), "w", "d", &acl_snap(C_WIN, SDDL))
            .is_err()
    );
    assert!(
        lm.record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.into()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "d"
        )
        .is_err()
    );
    assert!(
        lm.inspect_backups().is_err()
            && is_anchors_unreadable(&lm.verify_backup(&rec.id).unwrap_err())
    );
    let _ = std::fs::remove_dir(&link);

    let plink = dir.join("parent_j");
    create_junction(&plink, &victim);
    let pm = RegBackupManager::with_dir(plink.join("backups"));
    assert!(
        pm.export_key_with(&r, POWER_KEY, "t").await.is_err()
            && pm.save_copy("h.bak", b"x").is_err()
    );
    assert!(!victim.join("backups").exists());
    std::fs::create_dir(victim.join("backups")).unwrap();
    assert!(
        pm.save_copy("h.bak", b"x").is_err()
            && std::fs::read_dir(victim.join("backups")).unwrap().count() == 0
    );
    let _ = std::fs::remove_dir(&plink);

    let planted = dir.create_dir("planted");
    let phive = planted.join(HIVE_FILE);
    create_junction(&phive, &victim);
    let hm = RegBackupManager::with_dir(planted);
    assert!(
        hm.inspect_backups().is_err()
            && is_anchors_unreadable(&hm.verify_backup(&rec.id).unwrap_err())
    );
    let _ = std::fs::remove_dir(&phive);
}

#[test]
fn zone_a_validate_backup_id_table() {
    for (id, want) in [
        ("reg_20261224_120000_power.reg", Some(BackupKind::Registry)),
        ("reg_1.REG", Some(BackupKind::Registry)),
        (
            "acl_root_20261224.sddl.txt",
            Some(BackupKind::FolderPermissions),
        ),
        ("acl_win_1.SDDL.TXT", Some(BackupKind::FolderPermissions)),
        (
            "reg_20261224_blk.absent.json",
            Some(BackupKind::AbsentRegistryKey),
        ),
        ("reg_1.ABSENT.JSON", Some(BackupKind::AbsentRegistryKey)),
        ("a.txt", None),
        ("config.json", None),
        (".reg", None),
        (".sddl.txt", None),
        (".absent.json", None),
        ("../acl.sddl.txt", None),
        (r"..\a.absent.json", None),
        ("acl.sddl.txt:s", None),
        ("a.absent.json:s", None),
        (r"C:\acl.sddl.txt", None),
        ("acl\0.sddl.txt", None),
    ] {
        assert_eq!(validate_backup_id(id).is_ok(), want.is_some(), "{id}");
        if want.is_some() {
            assert_eq!(BackupKind::infer_from_id(id), want, "{id}");
        }
    }
}

#[tokio::test]
async fn zone_a_folder_permissions_and_absent_key_tables() {
    // FolderPermissions backup & restore.
    let dir = TempDir::new("zone_a_acl_abs");
    let bdir = dir.join("backups");
    let restorer = Arc::new(RecordingAclRestorer::default());
    let mgr = RegBackupManager::with_dir(bdir.clone()).with_acl_restorer(restorer.clone());
    for (target, snap) in [
        ("Windows", acl_snap(C_WIN, SDDL)),
        (r"C:\Windows\..\Temp", acl_snap(r"C:\Windows\..\Temp", SDDL)),
        (r"\\srv\share", acl_snap(r"\\srv\share", SDDL)),
        (r"\\?\C:\Windows", acl_snap(r"\\?\C:\Windows", SDDL)),
        (r"C:\Windows:ads", acl_snap(r"C:\Windows:ads", SDDL)),
        (C_WIN, format!("SDDL={SDDL}\n")),
        (C_WIN, acl_snap(r"C:\Program Files", SDDL)),
        (C_WIN, "# Path: C:\\Windows\n".into()),
        (
            C_WIN,
            format!("# Path: C:\\Windows\nSDDL={SDDL}\nSDDL={SDDL}\n"),
        ),
        (C_WIN, acl_snap(C_WIN, "NOT-VALID-SDDL")),
        (
            C_WIN,
            acl_snap(C_WIN, "O:BAD:(A;;FA;;;BA)S:(AU;FA;FA;;;WD)"),
        ),
    ] {
        assert!(
            mgr.save_folder_permissions_backup(Path::new(target), "w", "b", &snap)
                .is_err(),
            "{target}"
        );
    }
    let valid = mgr
        .save_folder_permissions_backup(Path::new(C_WIN), "win", "d", &acl_snap(C_WIN, SDDL))
        .unwrap();
    let noop = MockCommandRunner::new();
    assert!(matches!(
        RegBackupManager::with_dir(bdir.clone())
            .restore_backup_with(&noop, &valid.id)
            .await,
        Err(RestoreError::ImportFailed { .. })
    ));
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
    *restorer.fail.lock().unwrap() = Some("denied".into());
    assert!(matches!(
        mgr.restore_backup_with(&noop, &valid.id).await,
        Err(RestoreError::ImportFailed { .. })
    ));
    *restorer.fail.lock().unwrap() = None;

    let tampered = mgr
        .save_folder_permissions_backup(Path::new(r"C:\"), "root", "d", &acl_snap(r"C:\", SDDL))
        .unwrap();
    std::fs::write(
        &tampered.file_path,
        acl_snap(r"C:\", "O:BAD:(A;OICI;FA;;;WD)"),
    )
    .unwrap();
    let missing = mgr
        .save_folder_permissions_backup(
            Path::new(r"C:\ProgramData"),
            "pd",
            "d",
            &acl_snap(r"C:\ProgramData", SDDL),
        )
        .unwrap();
    std::fs::remove_file(&missing.file_path).unwrap();
    let stray = "acl_stray.sddl.txt";
    let sbytes = acl_snap(C_WIN, SDDL);
    std::fs::write(bdir.join(stray), &sbytes).unwrap();
    let mismatch = "acl_mismatch.reg";
    std::fs::write(bdir.join(mismatch), &sbytes).unwrap();
    anchor_raw(
        &mgr,
        &bdir,
        mismatch,
        "2026-12-24 12:00:00",
        C_WIN,
        BackupKind::FolderPermissions,
        sbytes.as_bytes(),
    );
    let before = restorer.calls.lock().unwrap().len();
    for (id, want) in [
        (
            tampered.id.as_str(),
            Some(BackupVerificationFailure::Sha256Mismatch),
        ),
        (
            missing.id.as_str(),
            Some(BackupVerificationFailure::FileMissing),
        ),
        (stray, None),
        (mismatch, Some(BackupVerificationFailure::ContentInvalid)),
    ] {
        let e = mgr.restore_backup_with(&noop, id).await.unwrap_err();
        assert!(
            want.map_or_else(|| is_not_found(&e, true), |w| is_ver_fail(&e, w)),
            "{id}: {e:?}"
        );
    }
    assert_eq!(restorer.calls.lock().unwrap().len(), before);
    assert!(is_ver_fail(
        &RegBackupManager::checked_at(bdir.clone())
            .verify_backup(&valid.id)
            .unwrap_err(),
        BackupVerificationFailure::UntrustedAnchor
    ));
    assert!(is_ver_fail(
        &RegBackupManager::checked_file_at(bdir.clone())
            .verify_backup(&valid.id)
            .unwrap_err(),
        BackupVerificationFailure::UnsafeOrUnreadable
    ));

    // AbsentRegistryKey backup & 7-scenario restore table.
    let long_key = SHELL_EXTENSIONS_BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    for (key, vals, pfx) in [
        ("HKLM", vec![CLSID_A.into()], None),
        (r"HKXX\Sub", vec![CLSID_A.into()], None),
        (r"HKLM\", vec![CLSID_A.into()], None),
        (SHELL_EXTENSIONS_BLOCKED_KEY, vec![], None),
        (SHELL_EXTENSIONS_BLOCKED_KEY, vec![String::new()], None),
        (
            SHELL_EXTENSIONS_BLOCKED_KEY,
            vec!["{aa}".into(), "{AA}".into()],
            None,
        ),
        (SHELL_EXTENSIONS_BLOCKED_KEY, vec![CLSID_A.into()], Some("")),
    ] {
        assert!(
            mgr.record_absent_key_backup(key, &vals, pfx, "b").is_err(),
            "{key}"
        );
    }
    let rec = mgr
        .record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.into(), CLSID_B.into()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "d",
        )
        .unwrap();
    let t_abs = mgr
        .record_absent_key_backup(
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &[CLSID_A.into()],
            Some(SHELL_EXTENSIONS_BLOCKED_PREFIX),
            "t",
        )
        .unwrap();
    std::fs::write(&t_abs.file_path, b"{\"version\":1}").unwrap();
    let bad_id = "reg_bad.absent.json";
    let bad_json = format!(
        "{{\"version\":99,\"key_path\":\"{}\",\"added_values\":[\"{CLSID_A}\"]}}",
        SHELL_EXTENSIONS_BLOCKED_KEY.replace('\\', r"\\")
    );
    std::fs::write(bdir.join(bad_id), &bad_json).unwrap();
    anchor_raw(
        &mgr,
        &bdir,
        bad_id,
        "2026-12-24 12:00:00",
        SHELL_EXTENSIONS_BLOCKED_KEY,
        BackupKind::AbsentRegistryKey,
        bad_json.as_bytes(),
    );
    let stray_a = "reg_stray.absent.json";
    std::fs::write(bdir.join(stray_a), std::fs::read(&rec.file_path).unwrap()).unwrap();
    assert!(is_ver_fail(
        &mgr.restore_backup_with(&noop, &t_abs.id).await.unwrap_err(),
        BackupVerificationFailure::Sha256Mismatch
    ));
    assert!(is_ver_fail(
        &mgr.restore_backup_with(&noop, bad_id).await.unwrap_err(),
        BackupVerificationFailure::ContentInvalid
    ));
    assert!(
        is_not_found(
            &mgr.restore_backup_with(&noop, stray_a).await.unwrap_err(),
            true
        ) && noop.executed().is_empty()
    );

    let del = |v: &str| format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /v {v} /f");
    let del_k = format!("reg.exe delete {SHELL_EXTENSIONS_BLOCKED_KEY} /f");
    let ours = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n    {CLSID_B}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n\r\n"
    );
    let empty = format!("\r\n{long_key}\r\n\r\n");
    let f_pre = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n    {{99999999-0000-0000-0000-000000000000}}    REG_SZ    a\r\n\r\n"
    );
    let f_post = format!(
        "\r\n{long_key}\r\n    {{99999999-0000-0000-0000-000000000000}}    REG_SZ    a\r\n\r\n"
    );
    let s_pre = format!(
        "\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    {SHELL_EXTENSIONS_BLOCKED_PREFIX}V.DLL\r\n\r\n{long_key}\\Sub\r\n"
    );
    let s_post = format!("\r\n{long_key}\r\n\r\n{long_key}\\Sub\r\n");
    let ovw = format!("\r\n{long_key}\r\n    {CLSID_A}    REG_SZ    IT\r\n\r\n");
    for (name, q0, q1, vok, kok, ok, exp) in [
        (
            "empty_del_key",
            CmdOutput::ok(ours.clone()),
            Some(CmdOutput::ok(empty.clone())),
            true,
            true,
            true,
            vec![del(CLSID_A), del(CLSID_B), del_k.clone()],
        ),
        (
            "foreign_kept",
            CmdOutput::ok(f_pre),
            Some(CmdOutput::ok(f_post)),
            true,
            true,
            true,
            vec![del(CLSID_A)],
        ),
        (
            "subkey_kept",
            CmdOutput::ok(s_pre),
            Some(CmdOutput::ok(s_post)),
            true,
            true,
            true,
            vec![del(CLSID_A)],
        ),
        (
            "overwritten",
            CmdOutput::ok(ovw.clone()),
            Some(CmdOutput::ok(ovw)),
            true,
            true,
            true,
            vec![],
        ),
        (
            "already_absent",
            CmdOutput::failed(1, "unable to find the specified registry key"),
            None,
            true,
            true,
            true,
            vec![],
        ),
        (
            "val_fail_aborts",
            CmdOutput::ok(ours.clone()),
            Some(CmdOutput::ok(empty.clone())),
            false,
            true,
            false,
            vec![del(CLSID_A)],
        ),
        (
            "key_fail_err",
            CmdOutput::ok(ours),
            Some(CmdOutput::ok(empty)),
            true,
            false,
            false,
            vec![del(CLSID_A), del(CLSID_B), del_k],
        ),
    ] {
        let r = MockCommandRunner::new();
        r.add_response("reg.exe query", q0);
        if let Some(a) = q1 {
            r.add_response_after("reg.exe delete", "reg.exe query", a);
        }
        r.add_response(
            "/v",
            if vok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "denied")
            },
        );
        r.add_response(
            "reg.exe delete",
            if kok {
                CmdOutput::ok("")
            } else {
                CmdOutput::failed(1, "denied")
            },
        );
        assert_eq!(
            mgr.restore_backup_with(&r, &rec.id).await.is_ok(),
            ok,
            "{name}"
        );
        assert_eq!(deletes_of(&r), exp, "{name}");
    }
}

#[cfg(windows)]
#[test]
fn zone_a_win32_acl_restore_is_non_recursive_and_rejects_junctions() {
    let dir = TempDir::new("w32_acl");
    let target = dir.create_dir("target");
    let child = target.join("child.txt");
    std::fs::write(&child, b"keep").unwrap();
    let link = dir.join("link");
    create_junction(&link, &target);
    let ins = acl::inspect_dir_security(&target).unwrap();
    let owner = ins.owner.as_ref().unwrap().sid.clone();
    let orig = ins.sddl.unwrap();
    let before = raw_kernel_sd_bytes(&child);
    let w32 = Win32FolderAclRestorer;
    assert!(w32.restore_sddl(&link, &orig).is_err());
    let _ = std::fs::remove_dir(&link);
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
    assert!(has_wd(&target) && !has_wd(&child) && raw_kernel_sd_bytes(&child) == before);
    w32.restore_sddl(&target, &orig).unwrap();
    assert!(!has_wd(&target) && raw_kernel_sd_bytes(&child) == before);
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
    let f = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let (info, mut needed) = (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, 0u32);
    unsafe {
        GetKernelObjectSecurity(
            f.as_raw_handle(),
            info,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    let mut buf = vec![0u8; needed as usize];
    assert_ne!(
        unsafe {
            GetKernelObjectSecurity(
                f.as_raw_handle(),
                info,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        },
        0
    );
    buf.truncate(needed as usize);
    buf
}
