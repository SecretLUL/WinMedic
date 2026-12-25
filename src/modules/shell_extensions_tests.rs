use super::*;
use crate::safety::reg_backup::{BackupIntegrityStatus, BackupKind, RegBackupManager};
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output, decode_output_in};
use crate::utils::event_xml::parse_events;
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::test_tmp::TempDir;
use std::sync::Arc;

const APP_ERRORS: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_app_error_1000.bin");
const CLSID_Q: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_clsid_find_dll_de.bin");
const BLOCKED: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_shell_ext_blocked.bin");
const VER_INFO: &[u8] = include_bytes!("../../tests/fixtures/console/powershell_version_info.bin");
const VISSHE: &str = r"C:\Program Files\Microsoft Office\root\Office16\VISSHE.DLL";
const OLD_V: &str = "<Data Name='ModuleVersion'>10.0.26100.9444<";
const NEW_V: &str = "<Data Name='ModuleVersion'>16.0.20527.20016<";
const C1: &str = "{506F4668-F13E-4AA1-BB04-B43203AB3CC0}";
const C2: &str = "{A394DCA9-3727-11D4-BD85-00C04F6B93A4}";
const C3: &str = "{D66DC78C-4F61-447F-942B-3FB6980118CF}";

fn reg_for(s: &InMemoryRegistryStore, dir: Option<&std::path::Path>) -> SafeRegistry {
    let mut r = SafeRegistry::new(Arc::new(s.clone())).with_auto_backup(dir.is_some());
    if let Some(d) = dir {
        r = r.with_backup_dir(d.to_path_buf());
    }
    r
}
fn store_with(b: Option<&str>) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    s.load_reg_query(&decode_output(CLSID_Q), RegView::Default);
    if let Some(x) = b {
        s.load_reg_query(x, RegView::Default);
    }
    s
}
fn visshe_id() -> String {
    let c = ShellExtCrash {
        module_path: VISSHE.into(),
        crashes: 2,
        versions: vec![],
    };
    c.issue_id()
}
fn exp_xml(ver: &str) -> String {
    let raw = decode_output_in(APP_ERRORS, CodePage::Ansi);
    raw.replace("SnippingTool.exe<", "explorer.exe<")
        .replace(r"C:\WINDOWS\System32\ucrtbase.dll", VISSHE)
        .replace(OLD_V, ver)
}
fn mock_for(xml: String) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    m.add_response("wevtutil.exe", CmdOutput::ok(xml));
    m.add_response("VersionInfo", CmdOutput::ok(decode_output(VER_INFO)));
    m
}

#[test]
fn fixtures_and_path_matching() {
    let raw = decode_output_in(APP_ERRORS, CodePage::Ansi);
    assert!(shell_extension_crashes(&parse_events(&raw), r"C:\WINDOWS").is_empty());
    let inside = raw.replace("SnippingTool.exe<", "explorer.exe<");
    assert!(shell_extension_crashes(&parse_events(&inside), r"C:\Windows").is_empty());
    let found = shell_extension_crashes(&parse_events(&exp_xml(NEW_V)), r"C:\Windows");
    assert!(found.len() == 1 && found[0].module_path == VISSHE);

    let un = include_str!("../../tests/fixtures/events/app_error_1000_unnamed_constructed.xml");
    let uc = shell_extension_crashes(&parse_events(un), r"C:\Windows");
    assert!(uc.len() == 1 && uc[0].crashes == 2);
    let bare = parse_events(&exp_xml(NEW_V).replace(VISSHE, "shell32.dll"));
    assert!(shell_extension_crashes(&bare, r"C:\Windows").is_empty());

    let vi = decode_output(VER_INFO);
    assert_eq!(file_version(&vi).as_deref(), Some("16.0.20527.20016"));
    assert_eq!(file_version("7-Zip|7-Zip"), None);
    assert!(program_name(&vi).is_some());

    let p = |d: &str, t: &str| {
        let q = format!(
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\CLSID\\{{11111111-2222-3333-4444-555555555555}}\\InprocServer32\r\n    (Default)    REG_SZ    {d}\r\n\r\n"
        );
        !clsids_of(&registry::parse_reg_query(&q), t).is_empty()
    };
    let foo = r"C:\Program Files\Foo\ShellExt.dll";
    let cases = [
        (foo, foo, true),
        (r"C:\Program Files\Other\shellext.dll", foo, false),
        (
            r"C:\Users\Jürgen\AppA\ShellExt.dll",
            r"C:\Users\jürgen\appa\shellext.dll",
            true,
        ),
        (
            r"C:\Users\Jürgen\AppB\ShellExt.dll",
            r"C:\Users\Jürgen\AppA\ShellExt.dll",
            false,
        ),
        (r"%LOCALAPPDATA%\AppB\ShellExt.dll", foo, false),
        ("ShellExt.dll", foo, false),
        (
            r"C:\Program Files\F?o\ShellExt.dll",
            r"C:\Program Files\Föo\ShellExt.dll",
            true,
        ),
        (
            r"C:\Program Files\F?o\ShellExt.dll",
            r"C:\Program Files\Foo\ShellExt.dll",
            false,
        ),
        (r"\\?\C:\Program Files\Foo\ShellExt.dll", foo, true),
        (r"\\?\C:\Windows\System32\ShellExt.dll", foo, false),
        (r"\\?\UNC\server\share\ShellExt.dll", foo, false),
    ];
    for (d, t, want) in cases {
        assert_eq!(p(d, t), want, "{d}");
    }
    let a = "{AAAAAAAA-0000-0000-0000-000000000000}".to_string();
    let b = "{BBBBBBBB-0000-0000-0000-000000000000}".to_string();
    let amb = vec![
        (a, r"C:\Users\Łukasz\AppA\ShellExt.dll".into()),
        (b, r"C:\Users\Žukasz\AppA\ShellExt.dll".into()),
    ];
    assert!(clsids_from_pairs(&amb, r"C:\Users\?ukasz\AppA\ShellExt.dll").is_empty());
}

#[tokio::test]
async fn updated_addon_and_denied_clsid_query() {
    let m = mock_for(exp_xml(OLD_V));
    let empty = InMemoryRegistryStore::new();
    let r = reg_for(&empty, None);
    assert!(
        findings(&m, &r, "crash_analysis", r"C:\Windows", true)
            .await
            .unwrap()
            .is_empty()
    );
    let tmp = TempDir::new("shellext_upd");
    let rb = reg_for(&empty, Some(tmp.path()));
    assert!(
        block(&m, &rb, &visshe_id(), r"C:\Windows", Some(tmp.path()))
            .await
            .is_err()
    );
    assert!(empty.recorded_writes().is_empty());

    let denied = InMemoryRegistryStore::new();
    denied.fail_reads_matching(r"classes\clsid", "denied");
    let rd = reg_for(&denied, None);
    assert!(registered_clsids(&rd, VISSHE).await.is_err());
    let mu = MockCommandRunner::new();
    mu.add_response("wevtutil.exe", CmdOutput::ok(exp_xml(OLD_V)));
    let kept = findings(&mu, &rd, "crash_analysis", r"C:\Windows", true)
        .await
        .unwrap();
    assert_eq!(kept.len(), 1);
    let scr = version_info_script(r"C:\A'B\x.dll");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&scr).await, 0);
}

#[tokio::test]
async fn blocking_backup_sticky_and_idempotency() {
    let bak = TempDir::new("shellext_blk");
    let id = visshe_id();
    let m = mock_for(exp_xml(NEW_V));
    let s = store_with(Some(&decode_output(BLOCKED)));
    let r = reg_for(&s, Some(bak.path()));
    block(&m, &r, &id, r"C:\Windows", Some(bak.path()))
        .await
        .unwrap();
    assert_eq!(
        (s.recorded_exports().len(), s.recorded_writes().len()),
        (1, 3)
    );
    let dup = findings(&m, &r, "crash_analysis", r"C:\Windows", true)
        .await
        .unwrap();
    assert!(!dup.iter().any(|i| i.id == id));
    assert!(
        block(&m, &r, &id, r"C:\Windows", Some(bak.path()))
            .await
            .is_err()
    );
    assert_eq!(s.recorded_writes().len(), 3);

    let sticky = store_with(Some(&decode_output(BLOCKED)));
    sticky.make_write_sticky(BLOCKED_KEY, Some(C2), RegView::Default);
    let rs = reg_for(&sticky, Some(bak.path()));
    let err = block(&m, &rs, &id, r"C:\Windows", Some(bak.path()))
        .await
        .unwrap_err();
    assert!(err.contains(C2));

    let nobak = store_with(Some(&decode_output(BLOCKED)));
    let rn = reg_for(&nobak, None);
    block(&m, &rn, &id, r"C:\Windows", None).await.unwrap();
    assert!(nobak.recorded_exports().is_empty());
}

#[tokio::test]
async fn absent_key_backup_restore_and_fail_closed() {
    let bak = TempDir::new("shellext_abs");
    let lk = BLOCKED_KEY.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1);
    let v = format!("REG_SZ    {BLOCKED_BY_WINMEDIC}VISSHE.DLL");
    let after = format!("\r\n{lk}\r\n    {C1}    {v}\r\n    {C2}    {v}\r\n    {C3}    {v}\r\n");
    let m = mock_for(exp_xml(NEW_V));
    let s = store_with(None);
    let r = reg_for(&s, Some(bak.path()));
    block(&m, &r, &visshe_id(), r"C:\Windows", Some(bak.path()))
        .await
        .unwrap();
    assert!(s.recorded_exports().is_empty() && s.recorded_writes().len() == 3);

    let mgr = RegBackupManager::with_dir(bak.path().to_path_buf());
    let list = mgr.list_backups();
    assert!(list.len() == 1 && list[0].kind == BackupKind::AbsentRegistryKey);
    let st = mgr.inspect_backups().unwrap()[0].integrity_status;
    assert_eq!(st, BackupIntegrityStatus::Verified);

    for (foreign, want_del_key) in [(false, true), (true, false)] {
        let ex = if foreign {
            "    {9421DD08-935F-4701-A9CA-22DF90AC4EA6}    REG_SZ    \r\n"
        } else {
            ""
        };
        let mr = MockCommandRunner::new();
        mr.add_response("reg.exe query", CmdOutput::ok(format!("{after}{ex}\r\n")));
        mr.add_response_after(
            "reg.exe delete",
            "reg.exe query",
            CmdOutput::ok(format!("\r\n{lk}\r\n{ex}\r\n")),
        );
        mr.add_response("reg.exe delete", CmdOutput::ok(""));
        mgr.restore_backup_with(&mr, &list[0].id).await.unwrap();
        let has_key = mr
            .executed()
            .iter()
            .any(|c| c == &format!("reg.exe delete {BLOCKED_KEY} /f"));
        assert_eq!(has_key, want_del_key);
    }

    let bad = bak.path().join("not_a_dir");
    std::fs::write(&bad, b"x").unwrap();
    let fs = store_with(None);
    let rf = reg_for(&fs, Some(&bad));
    assert!(
        block(&m, &rf, &visshe_id(), r"C:\Windows", Some(&bad))
            .await
            .is_err()
    );
    assert!(fs.recorded_writes().is_empty());
}
