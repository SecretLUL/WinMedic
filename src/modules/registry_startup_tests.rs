use super::*;
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::MockCommandRunner;
use crate::utils::registry::{InMemoryRegistryStore, RegData};
use crate::utils::test_tmp::TempDir;

fn real_run_key() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../tests/fixtures/console/reg_query_run_hklm.bin"
    ))
}
fn run_key_plus(values: &[(&str, &str)]) -> String {
    let mut text = real_run_key().trim_end().to_string();
    for (name, data) in values {
        text.push_str(&format!("\r\n    {name}    REG_SZ    {data}"));
    }
    text + "\r\n"
}
fn drives(l: char) -> u32 {
    match l {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    }
}
fn store_from(output: &str) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    s.load_reg_query(output, RegView::Default);
    s
}
fn mod_with(store: &InMemoryRegistryStore, backup: bool) -> RegistryStartupModule {
    RegistryStartupModule::with_runner(
        ModuleConfig {
            auto_backup_registry: backup,
            ..ModuleConfig::default()
        },
        Arc::new(MockCommandRunner::new()),
    )
    .with_registry(Arc::new(store.clone()))
    .with_drive_type(Arc::new(drives))
}

#[tokio::test]
async fn scan_drive_type_guards_and_unreadable_key() {
    let store = store_from(&run_key_plus(&[
        (
            "My_Old Tool",
            r#""C:\WinMedic-no-such-dir\tool.exe" --tray"#,
        ),
        ("Mapped", r#""Z:\WinMedic-no-such-dir\tool.exe""#),
        ("Usb", r"E:\WinMedic-no-such-dir\tool.exe"),
        ("Share", r#""\\winmedic.invalid\share\tool.exe""#),
        ("Verbatim Gone", r"\\?\C:\WinMedic-no-such-dir\tool.exe"),
    ]));
    let ids: Vec<String> = mod_with(&store, false)
        .scan(None)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    for ok in ["Mapped", "Usb", "Share"] {
        assert!(!ids.contains(&issue_id(RUN_KEYS[1].1, ok)));
    }
    for gone in ["My_Old Tool", "Verbatim Gone"] {
        assert!(ids.contains(&issue_id(RUN_KEYS[1].1, gone)));
    }
    let bad = InMemoryRegistryStore::new();
    bad.fail_reads_matching(
        r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
        "Access denied",
    );
    let bm = mod_with(&bad, false);
    assert!(bm.scan(None).await.unwrap().is_empty() && bm.not_checked().len() == 1);
}

#[tokio::test]
async fn fix_backup_fail_closed_and_readback_gates() {
    let tmp = TempDir::new("reg_startup_backup");
    let store = store_from(&run_key_plus(&[(
        "OldApp",
        r"C:\WinMedic-no-such-dir\old.exe",
    )]));
    let id = issue_id(RUN_KEYS[1].1, "OldApp");
    mod_with(&store, true)
        .with_backup_dir(tmp.path().to_path_buf())
        .fix(&id, None)
        .await
        .unwrap();
    assert!(!store.recorded_exports().is_empty());
    assert_eq!(
        store.get_value_sync(RUN_KEYS[1].0, "OldApp", RegView::Default),
        None
    );
    assert_eq!(
        RegBackupManager::with_dir(tmp.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );

    let tmp_f = TempDir::new("reg_startup_backup_fail");
    let sf = store_from(&run_key_plus(&[(
        "OldApp",
        r"C:\WinMedic-no-such-dir\old.exe",
    )]));
    sf.fail_exports_matching(r"CurrentVersion\Run", "Access denied");
    let err = mod_with(&sf, true)
        .with_backup_dir(tmp_f.path().to_path_buf())
        .fix(&id, None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted:") && sf.recorded_deletes().is_empty());

    let sticky = store_from(&run_key_plus(&[("T", r"C:\WinMedic-no-such-dir\t.exe")]));
    sticky.make_delete_sticky(RUN_KEYS[1].0, Some("T"), RegView::Default);
    assert!(
        mod_with(&sticky, false)
            .fix(&issue_id(RUN_KEYS[1].1, "T"), None)
            .await
            .is_err()
    );
}

#[test]
fn path_extraction_unicode_and_id_validation() {
    let fixed = |_: char| DRIVE_FIXED;
    let val = |n: &str, d: &str| RegValue {
        name: n.into(),
        kind: "REG_SZ".into(),
        data: d.into(),
    };
    assert_eq!(
        missing_target(&val("(Standard)", r"C:\No\t.exe"), &drives),
        None
    );
    assert_eq!(
        missing_target(&val("E", r"C:\Users\%USERNAME%\t.exe"), &fixed),
        None
    );
    assert!(missing_target(&val("E", r"C:\No\a.exe --url=https://a/?b=1"), &fixed).is_some());
    assert_eq!(
        RegistryStartupModule::extract_exe_path("C:\\Users\\\u{130}lkay\\t.exe /bg"),
        Some(PathBuf::from("C:\\Users\\\u{130}lkay\\t.exe"))
    );
    assert_eq!(
        RegistryStartupModule::extract_exe_path("C:\\Program Files\\\u{212B}\u{212A}\\t.exe --m"),
        Some(PathBuf::from("C:\\Program Files\\\u{212B}\u{212A}\\t.exe"))
    );

    let dir = TempDir::new("run_unicode");
    let prog = dir.create_dir("\u{141}ukasz_\u{20ac}").join("tool.exe");
    std::fs::write(&prog, b"").unwrap();
    let replaced = format!("\"{}\" --tray", prog.display()).replace('\u{20ac}', "?");
    assert_eq!(missing_target(&val("Tool", &replaced), &drives), None);
    assert!(crate::cli::validate_issue_id(&issue_id(RUN_KEYS[1].1, &"a".repeat(5000))).is_ok());
}

#[tokio::test]
async fn unquoted_program_files_x86_prefix_safety() {
    let dir = TempDir::new("reg_startup_pf_x86");
    let _prefix_dir = dir.create_dir("Program Files");
    let missing = dir.join(r"Program Files (x86)\OldApp\old.exe");
    let store = InMemoryRegistryStore::new();
    store.insert_value(
        RUN_KEYS[1].0,
        "OldApp",
        RegData::Sz(format!("{} --tray", missing.display())),
        RegView::Default,
    );
    let m = mod_with(&store, false);
    let id = issue_id(RUN_KEYS[1].1, "OldApp");
    assert!(m.scan(None).await.unwrap().iter().any(|i| i.id == id));
    m.fix(&id, None).await.unwrap();
    assert_eq!(
        store.get_value_sync(RUN_KEYS[1].0, "OldApp", RegView::Default),
        None
    );

    std::fs::write(dir.join("Program Files.exe"), b"exe").unwrap();
    let val = RegValue {
        name: "E".into(),
        kind: "REG_SZ".into(),
        data: format!("{} --tray", missing.display()),
    };
    assert_eq!(missing_target(&val, &|_| DRIVE_FIXED), None);
}
