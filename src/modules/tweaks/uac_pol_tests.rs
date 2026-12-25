use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashMap;
use std::sync::Mutex;

const AV_PRODUCTS_FIXTURE: &str =
    include_str!("../../../tests/fixtures/console/powershell_av_products.bin");

fn uac_store(val: Option<u32>) -> InMemoryRegistryStore {
    let store = InMemoryRegistryStore::new();
    if let Some(v) = val {
        store.insert_dword_view(UAC_POLICY_KEY, ENABLE_LUA_VALUE, v, RegView::Wow64_64);
    }
    store
}

struct MockPolicyFs {
    inner: StdPolicyFs,
    read_errors: Mutex<HashMap<PathBuf, String>>,
    remove_errors: Mutex<HashMap<PathBuf, String>>,
    recreate: Mutex<HashMap<PathBuf, Vec<u8>>>,
}

impl MockPolicyFs {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdPolicyFs,
            read_errors: Mutex::new(HashMap::new()),
            remove_errors: Mutex::new(HashMap::new()),
            recreate: Mutex::new(HashMap::new()),
        })
    }
}

impl PolicyFs for MockPolicyFs {
    fn read_pol(&self, path: &Path) -> Result<PolFileRead, String> {
        if let Some(err) = self.read_errors.lock().unwrap().get(path) {
            return Err(err.clone());
        }
        self.inner.read_pol(path)
    }

    fn read_all(&self, path: &Path) -> Result<Vec<u8>, String> {
        self.inner.read_all(path)
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        if let Some(err) = self.remove_errors.lock().unwrap().get(path) {
            return Err(err.clone());
        }
        self.inner.remove_file(path)?;
        if let Some(bytes) = self.recreate.lock().unwrap().remove(path) {
            std::fs::write(path, bytes).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

struct MockPathExistence(HashMap<String, PathProbe>);

impl MockPathExistence {
    fn new(entries: &[(&str, PathProbe)]) -> Self {
        Self(
            entries
                .iter()
                .map(|(p, v)| (p.to_ascii_lowercase(), *v))
                .collect(),
        )
    }
}

impl PathExistence for MockPathExistence {
    fn probe(&self, path: &Path) -> PathProbe {
        self.0
            .get(&path.to_string_lossy().to_ascii_lowercase())
            .copied()
            .unwrap_or(PathProbe::Missing)
    }
}

fn sandbox_paths(dir: &TempDir) -> UacPolPaths {
    UacPolPaths::new(
        dir.join(r"Windows\System32\GroupPolicy\Machine\Registry.pol"),
        dir.join(r"Windows\System32\GroupPolicy\User\Registry.pol"),
        dir.create_dir("backups"),
        dir.create_dir("Windows"),
    )
}

#[tokio::test]
async fn inert_seams_run_no_commands_and_uac_scan_gates_correctly() {
    let dir = TempDir::new("uac_scan");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();
    let cfg = ModuleConfig::default();

    let nc = Unchecked::default();
    assert!(
        scan(
            &mock,
            &cfg,
            &paths,
            &|_| DRIVE_FIXED,
            &UacPolSeams::inert(),
            &nc
        )
        .await
        .is_empty()
    );
    assert!(nc.notes().is_empty() && mock.executed().is_empty());

    let failing = InMemoryRegistryStore::new();
    failing.fail_reads_matching("policies\\system", "access denied");
    for (case, store, expect_flag, expect_note) in [
        ("disabled", uac_store(Some(0)), true, false),
        ("enabled", uac_store(Some(1)), false, false),
        ("missing", uac_store(None), false, false),
        ("read_error", failing, false, true),
    ] {
        let nc = Unchecked::default();
        let seams = UacPolSeams {
            uac_registry: Some(Arc::new(store)),
            ..UacPolSeams::inert()
        };
        let issues = scan(&mock, &cfg, &paths, &|_| DRIVE_FIXED, &seams, &nc).await;
        if expect_flag {
            assert_eq!(issues.len(), 1, "{case}");
            let i = &issues[0];
            assert_eq!(
                (i.id.as_str(), i.severity, i.risk_score),
                (UAC_DISABLED_ID, Severity::Critical, RiskScore::High)
            );
            assert!(
                !i.is_selected
                    && i.requires_reboot
                    && i.effective_repair_phase() == RepairPhase::PoliciesAndServices
            );
        } else {
            assert!(issues.is_empty(), "{case}: {issues:?}");
        }
        let notes = if expect_note {
            vec![UAC_NOT_CHECKED.to_string()]
        } else {
            vec![]
        };
        assert_eq!(nc.notes(), notes, "{case}");
    }
}

#[tokio::test]
async fn uac_fix_backs_up_verifies_and_aborts_on_backup_or_readback_failure() {
    let dir = TempDir::new("uac_fix");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();
    let cfg = ModuleConfig::default();

    let reg = uac_store(Some(0));
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(reg.clone())),
        ..UacPolSeams::inert()
    };
    assert!(handles_issue(UAC_DISABLED_ID));
    fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert_eq!(
        reg.get_value_sync(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64),
        Some(RegData::Dword(1))
    );
    assert_eq!(reg.recorded_writes().len(), 1);
    let backups = RegBackupManager::with_dir(paths.backup_dir.clone()).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, UAC_POLICY_KEY);
    let raw = std::fs::read(&backups[0].file_path).unwrap();
    let units: Vec<u16> = raw[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u16::from_le_bytes(p))
        .collect();
    assert_eq!(&raw[..2], b"\xFF\xFE");
    assert!(
        String::from_utf16(&units)
            .unwrap()
            .contains(r#""EnableLUA"=dword:00000000"#)
    );

    // Re-running when already enabled is a no-op.
    fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert_eq!(reg.recorded_writes().len(), 1);

    // Sticky write or read-back error returns Err.
    let sticky = uac_store(Some(0));
    sticky.make_write_sticky(UAC_POLICY_KEY, Some(ENABLE_LUA_VALUE), RegView::Wow64_64);
    let verr = uac_store(Some(0));
    verr.fail_verify_read_after_mutation("simulated error");
    for s in [sticky, verr] {
        let seams = UacPolSeams {
            uac_registry: Some(Arc::new(s)),
            ..UacPolSeams::inert()
        };
        assert!(
            fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &seams)
                .await
                .is_err()
        );
    }

    // Backup directory blocked by regular file -> abort before write.
    let bad_paths = UacPolPaths::new(
        dir.join("M.pol"),
        dir.join("U.pol"),
        dir.write_file("not_a_dir", b"x"),
        dir.create_dir("W"),
    );
    let untouched = uac_store(Some(0));
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(untouched.clone())),
        ..UacPolSeams::inert()
    };
    assert!(
        fix(UAC_DISABLED_ID, &mock, &cfg, &bad_paths, &seams)
            .await
            .is_err()
    );
    assert!(untouched.recorded_writes().is_empty());
    assert_eq!(
        untouched.get_value_sync(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64),
        Some(RegData::Dword(0))
    );
}

#[tokio::test]
async fn registry_pol_scan_and_fix_cover_corrupt_recreated_locked_and_gpupdate_warn() {
    let dir = TempDir::new("pol_scan_fix");
    let paths = sandbox_paths(&dir);
    let fs = MockPolicyFs::new();
    let seams = UacPolSeams {
        policy_fs: Some(fs.clone()),
        ..UacPolSeams::inert()
    };
    let mock = MockCommandRunner::new();
    mock.add_response("gpupdate.exe /force", CmdOutput::ok(""));
    let cfg = ModuleConfig::default();

    // Missing -> clean; valid Machine + empty User -> flags User only.
    let nc = Unchecked::default();
    assert!(
        scan(&mock, &cfg, &paths, &|_| DRIVE_FIXED, &seams, &nc)
            .await
            .is_empty()
    );
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        PREG_HEADER,
    );
    dir.write_file(r"Windows\System32\GroupPolicy\User\Registry.pol", b"");
    let issues = scan(&mock, &cfg, &paths, &|_| DRIVE_FIXED, &seams, &nc).await;
    assert_eq!(issues.len(), 1);
    assert_eq!(
        (
            issues[0].id.as_str(),
            issues[0].risk_score,
            issues[0].is_selected,
            issues[0].requires_reboot
        ),
        (POL_USER_CORRUPT_ID, RiskScore::High, false, false)
    );

    // Corrupt Machine + unreadable User -> flags Machine + records unchecked note.
    let corrupt = b"CORRUPT_DATA_1234";
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        corrupt,
    );
    fs.read_errors
        .lock()
        .unwrap()
        .insert(paths.user_pol.clone(), "permission denied".into());
    let nc = Unchecked::default();
    let issues = scan(&mock, &cfg, &paths, &|_| DRIVE_FIXED, &seams, &nc).await;
    assert_eq!(issues[0].id, POL_MACHINE_CORRUPT_ID);
    assert_eq!(nc.notes(), vec![POL_NOT_CHECKED.to_string()]);
    fs.read_errors.lock().unwrap().clear();

    // Machine fix quarantines, removes, and invokes gpupdate.
    fix(POL_MACHINE_CORRUPT_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert!(!paths.machine_pol.exists());
    assert!(mock.executed().contains(&"gpupdate.exe /force".to_string()));
    let bak: Vec<_> = std::fs::read_dir(&paths.backup_dir)
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(bak.len(), 1);
    assert_eq!(std::fs::read(bak[0].path()).unwrap(), corrupt.as_slice());

    // Recreated with valid PReg header -> Ok; recreated corrupt -> Err; locked remove -> Err.
    fs.recreate
        .lock()
        .unwrap()
        .insert(paths.user_pol.clone(), PREG_HEADER.to_vec());
    fix(POL_USER_CORRUPT_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&paths.user_pol).unwrap(), PREG_HEADER);

    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        b"STILL_BAD",
    );
    fs.recreate
        .lock()
        .unwrap()
        .insert(paths.machine_pol.clone(), b"BAD_AGAIN".to_vec());
    assert!(
        fix(POL_MACHINE_CORRUPT_ID, &mock, &cfg, &paths, &seams)
            .await
            .is_err()
    );

    dir.write_file(
        r"Windows\System32\GroupPolicy\User\Registry.pol",
        b"LOCKED_BAD",
    );
    fs.remove_errors
        .lock()
        .unwrap()
        .insert(paths.user_pol.clone(), "sharing violation".into());
    assert!(
        fix(POL_USER_CORRUPT_ID, &mock, &cfg, &paths, &seams)
            .await
            .is_err()
    );
    assert!(paths.user_pol.exists());

    // gpupdate failure when file is gone still returns Ok with warning.
    let gfail = MockCommandRunner::new();
    gfail.add_response("gpupdate.exe /force", CmdOutput::failed(1, "blocked"));
    dir.write_file(r"Windows\System32\GroupPolicy\Machine\Registry.pol", b"BAD");
    let clean_fs = UacPolSeams {
        policy_fs: Some(MockPolicyFs::new()),
        ..UacPolSeams::inert()
    };
    let msg = fix(POL_MACHINE_CORRUPT_ID, &gfail, &cfg, &paths, &clean_fs)
        .await
        .unwrap();
    assert!(msg.contains("gpupdate /force exited with code 1"), "{msg}");
}

#[tokio::test]
async fn orphaned_av_parses_fixture_filters_safely_and_quotes_guids() {
    let AvQueryResult::Products(products) = parse_av_products_json(AV_PRODUCTS_FIXTURE).unwrap()
    else {
        panic!("expected Products");
    };
    assert_eq!(products.len(), 1);
    assert!(is_builtin_defender(&products[0]));
    let roots = KnownRoots::from_windows_root(Path::new(r"C:\Windows"));
    assert!(
        find_orphaned_av_products(
            &products,
            &roots,
            &|_| DRIVE_FIXED,
            &MockPathExistence::new(&[])
        )
        .is_empty()
    );

    let dir = TempDir::new("av_scan");
    let mut paths = sandbox_paths(&dir);
    paths.windows_root = PathBuf::from(r"C:\Windows");
    let cfg = ModuleConfig::default();

    // Missing SecurityCenter2 namespace -> skip; exit 1 or CIM error -> not_checked.
    let empty_seams = UacPolSeams {
        path_probe: Some(Arc::new(MockPathExistence::new(&[]))),
        ..UacPolSeams::inert()
    };
    for (case, out, expect_note) in [
        (
            "missing_ns",
            CmdOutput::ok(
                r#"{"ok":false,"namespace_missing":true,"error_id":"HRESULT 0x8004100e","error":"x"}"#,
            ),
            None,
        ),
        (
            "ps_exit",
            CmdOutput::failed(1, "failed"),
            Some(ORPHANED_AV_NOT_CHECKED),
        ),
        (
            "cim_err",
            CmdOutput::ok(
                r#"{"ok":false,"namespace_missing":false,"error_id":"AccessDenied","error":"x"}"#,
            ),
            Some(ORPHANED_AV_NOT_CHECKED),
        ),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("AntiVirusProduct", out);
        let nc = Unchecked::default();
        assert!(
            scan(&m, &cfg, &paths, &|_| DRIVE_FIXED, &empty_seams, &nc)
                .await
                .is_empty(),
            "{case}"
        );
        assert_eq!(
            nc.notes(),
            expect_note
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
            "{case}"
        );
    }

    // Only missing local fixed-drive third-party registration is flagged, advice-only.
    let json = r#"{"ok":true,"namespace_missing":false,"products":[
        {"display_name":"Windows Defender","instance_guid":"{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}","product_state":397568,"path_to_signed_product_exe":"windowsdefender://","path_to_signed_reporting_exe":""},
        {"display_name":"Active AV","instance_guid":"{1}","product_state":266240,"path_to_signed_product_exe":"C:\\Program Files\\ActiveAV\\ui.exe","path_to_signed_reporting_exe":"C:\\Program Files\\ActiveAV\\missing.exe"},
        {"display_name":"Network AV","instance_guid":"{2}","product_state":266240,"path_to_signed_product_exe":"Z:\\NetAV\\ui.exe","path_to_signed_reporting_exe":""},
        {"display_name":"Removable AV","instance_guid":"{3}","product_state":266240,"path_to_signed_product_exe":"E:\\UsbAV\\ui.exe","path_to_signed_reporting_exe":""},
        {"display_name":"Locked AV","instance_guid":"{4}","product_state":266240,"path_to_signed_product_exe":"C:\\Program Files\\LockedAV\\ui.exe","path_to_signed_reporting_exe":""},
        {"display_name":"Env AV","instance_guid":"{5}","product_state":266240,"path_to_signed_product_exe":"%CUSTOM_AV%\\ui.exe","path_to_signed_reporting_exe":""},
        {"display_name":"Empty AV","instance_guid":"{6}","product_state":262144,"path_to_signed_product_exe":"","path_to_signed_reporting_exe":""},
        {"display_name":"Stale O'Brien AV","instance_guid":"{7}","product_state":266240,"path_to_signed_product_exe":"\"C:\\Program Files\\OldAV\\av.exe\" --tray","path_to_signed_reporting_exe":"%ProgramFiles%\\OldAV\\rep.exe"}
    ]}"#;
    let m = MockCommandRunner::new();
    m.add_response("AntiVirusProduct", CmdOutput::ok(json));
    let probe = MockPathExistence::new(&[
        (r"C:\Program Files\ActiveAV\ui.exe", PathProbe::Exists),
        (r"C:\Program Files\LockedAV\ui.exe", PathProbe::Unknown),
        (r"C:\Program Files\OldAV\av.exe", PathProbe::Missing),
        (r"C:\Program Files\OldAV\rep.exe", PathProbe::Missing),
    ]);
    let drives = |c: char| match c {
        'C' => DRIVE_FIXED,
        'Z' => 4,
        'E' => 2,
        _ => 1,
    };
    let seams = UacPolSeams {
        path_probe: Some(Arc::new(probe)),
        ..UacPolSeams::inert()
    };
    let issues = scan(&m, &cfg, &paths, &drives, &seams, &Unchecked::default()).await;
    assert_eq!(issues.len(), 1);
    let i = &issues[0];
    assert_eq!(
        (i.id.as_str(), i.severity, i.advice_only, i.is_selected),
        (ORPHANED_AV_ID, Severity::Warning, true, false)
    );
    assert!(
        i.technical_details.contains("Stale O'Brien AV")
            && !i.technical_details.contains("Active AV")
            && !i.technical_details.contains("Network AV")
            && !i.technical_details.contains("Locked AV")
    );
    assert!(i.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    assert!(
        !handles_issue(ORPHANED_AV_ID)
            && fix(ORPHANED_AV_ID, &m, &cfg, &paths, &seams).await.is_err()
    );

    let off = [OrphanedAvProduct {
        product: AvProduct {
            display_name: "Legacy AV".into(),
            instance_guid: "{BAD'GUID}".into(),
            product_state: Some(0x040000),
            path_to_signed_product_exe: r"C:\Program Files\LegacyAV\av.exe".into(),
            path_to_signed_reporting_exe: String::new(),
        },
        missing_paths: vec![PathBuf::from(r"C:\Program Files\LegacyAV\av.exe")],
    }];
    let off_issue = build_orphaned_av_issue(&off);
    assert_eq!(off_issue.severity, Severity::Info);
    assert!(
        off_issue
            .fix_steps
            .iter()
            .any(|s| s.contains("'{BAD''GUID}'"))
    );
}

#[test]
fn std_policy_fs_handles_files_dirs_and_rejects_junctions() {
    let dir = TempDir::new("uac_pol_std_fs");
    let sub = dir.create_dir("subdir");
    let file = dir.write_file("valid.pol", PREG_HEADER);
    let missing = dir.join("missing.pol");
    let fs = StdPolicyFs;
    assert_eq!(fs.read_pol(&missing).unwrap(), PolFileRead::Missing);
    assert!(evaluate_pol_file(&fs.read_pol(&file).unwrap()).is_none());
    assert!(fs.read_pol(&sub).is_err());

    let probe = StdPathExistence;
    assert_eq!(
        (probe.probe(&file), probe.probe(&sub), probe.probe(&missing)),
        (PathProbe::Exists, PathProbe::Missing, PathProbe::Missing)
    );

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let victim = dir.create_dir("victim");
        let victim_pol = victim.join("Registry.pol");
        std::fs::write(&victim_pol, b"BADPOL").unwrap();
        let parent_junc = dir.join("parent_link");
        let real_parent = dir.create_dir("real_parent");
        let leaf_junc = real_parent.join("Registry.pol");
        for link in [&parent_junc, &leaf_junc] {
            let st = std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(link)
                .arg(&victim)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .unwrap();
            assert!(st.status.success());
        }
        for (case, target) in [
            (
                "existing_behind_parent_junction",
                parent_junc.join("Registry.pol"),
            ),
            (
                "missing_behind_parent_junction",
                parent_junc.join("Missing.pol"),
            ),
            ("leaf_junction", leaf_junc.clone()),
        ] {
            assert!(
                fs.read_pol(&target).is_err()
                    && fs.read_all(&target).is_err()
                    && fs.remove_file(&target).is_err(),
                "{case}"
            );
        }
        let absent = dir.join(r"no_such_parent\Registry.pol");
        assert_eq!(fs.read_pol(&absent).unwrap(), PolFileRead::Missing);
        assert!(fs.remove_file(&absent).is_ok());
        assert_eq!(std::fs::read(&victim_pol).unwrap(), b"BADPOL");
        let _ = std::fs::remove_dir(&leaf_junc);
        let _ = std::fs::remove_dir(&parent_junc);
    }
}
