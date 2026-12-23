use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashMap;
use std::sync::Mutex;

/// Real read-only capture from Windows 11 Pro (German UI); see `tests/fixtures/README.md`.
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
    recreate_after_remove: Mutex<HashMap<PathBuf, Vec<u8>>>,
}

impl MockPolicyFs {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdPolicyFs,
            read_errors: Mutex::new(HashMap::new()),
            remove_errors: Mutex::new(HashMap::new()),
            recreate_after_remove: Mutex::new(HashMap::new()),
        })
    }

    fn fail_read(&self, path: &Path, err: &str) {
        self.read_errors
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), err.to_string());
    }

    fn fail_remove(&self, path: &Path, err: &str) {
        self.remove_errors
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), err.to_string());
    }

    fn recreate_on_remove(&self, path: &Path, bytes: Vec<u8>) {
        self.recreate_after_remove
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), bytes);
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
        if let Some(bytes) = self.recreate_after_remove.lock().unwrap().remove(path) {
            std::fs::write(path, bytes).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

struct MockPathExistence {
    map: HashMap<String, PathProbe>,
}

impl MockPathExistence {
    fn new(entries: &[(&str, PathProbe)]) -> Self {
        Self {
            map: entries
                .iter()
                .map(|(p, probe)| (p.to_ascii_lowercase(), *probe))
                .collect(),
        }
    }
}

impl PathExistence for MockPathExistence {
    fn probe(&self, path: &Path) -> PathProbe {
        let key = path.to_string_lossy().to_ascii_lowercase();
        self.map.get(&key).copied().unwrap_or(PathProbe::Missing)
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
async fn inert_seams_run_no_commands_and_emit_nothing() {
    let dir = TempDir::new("uac_pol_inert");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &UacPolSeams::inert(),
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert!(unchecked.notes().is_empty());
    assert!(mock.executed().is_empty());
}

#[tokio::test]
async fn uac_detects_disabled_ignores_enabled_or_missing_and_records_not_checked_on_error() {
    let dir = TempDir::new("uac_scan");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();

    // EnableLUA == 0 -> High risk, unticked, reboot required, Phase 2.
    let unchecked = Unchecked::default();
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(uac_store(Some(0)))),
        ..UacPolSeams::inert()
    };
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, UAC_DISABLED_ID);
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(!issue.is_selected);
    assert!(issue.requires_reboot);
    assert_eq!(
        issue.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
    assert!(issue.fix_steps.iter().any(|s| s.contains("backup")));
    assert!(issue.fix_steps.iter().any(|s| s.contains("Re-read")));
    assert!(unchecked.notes().is_empty());

    // EnableLUA == 1 and missing -> healthy.
    for val in [Some(1), None] {
        let unchecked = Unchecked::default();
        let seams = UacPolSeams {
            uac_registry: Some(Arc::new(uac_store(val))),
            ..UacPolSeams::inert()
        };
        let issues = scan(
            &mock,
            &ModuleConfig::default(),
            &paths,
            &|_| DRIVE_FIXED,
            &seams,
            &unchecked,
        )
        .await;
        assert!(issues.is_empty(), "value {val:?} should not flag UAC");
        assert!(unchecked.notes().is_empty());
    }

    // Read error -> not_checked, never healthy.
    let unchecked = Unchecked::default();
    let failing = InMemoryRegistryStore::new();
    failing.fail_reads_matching("policies\\system", "access denied");
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(failing)),
        ..UacPolSeams::inert()
    };
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert_eq!(unchecked.notes(), vec![UAC_NOT_CHECKED.to_string()]);
}

#[tokio::test]
async fn uac_fix_backs_up_writes_verifies_and_handles_reapply_or_already_enabled() {
    let dir = TempDir::new("uac_fix");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();
    let cfg = ModuleConfig::default();

    // Happy path: creates anchored single-value backup in temp dir, writes 1, reads back 1.
    let reg = uac_store(Some(0));
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(reg.clone())),
        ..UacPolSeams::inert()
    };
    assert!(handles_issue(UAC_DISABLED_ID));
    let msg = fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert!(!msg.is_empty());
    assert_eq!(
        reg.get_value_sync(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64),
        Some(RegData::Dword(1))
    );
    assert_eq!(reg.recorded_writes().len(), 1);
    let backups = RegBackupManager::with_dir(paths.backup_dir.clone()).list_backups();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].key_path, UAC_POLICY_KEY);
    let raw = std::fs::read(&backups[0].file_path).unwrap();
    assert_eq!(&raw[..2], b"\xFF\xFE");
    let u16s: Vec<u16> = raw[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let reg_text = String::from_utf16(&u16s).unwrap();
    assert!(reg_text.contains(r#""EnableLUA"=dword:00000000"#));

    // Re-running after fix reports already enabled without writing again.
    let _ = fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &seams)
        .await
        .unwrap();
    assert_eq!(reg.recorded_writes().len(), 1);

    // Read-back stays 0 -> Err.
    let reapply = uac_store(Some(0));
    reapply.make_write_sticky(UAC_POLICY_KEY, Some(ENABLE_LUA_VALUE), RegView::Wow64_64);
    let reapply_seams = UacPolSeams {
        uac_registry: Some(Arc::new(reapply)),
        ..UacPolSeams::inert()
    };
    assert!(
        fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &reapply_seams)
            .await
            .is_err()
    );

    // Read-back error -> Err.
    let verify_err = uac_store(Some(0));
    verify_err.fail_verify_read_after_mutation("simulated error");
    let verify_seams = UacPolSeams {
        uac_registry: Some(Arc::new(verify_err)),
        ..UacPolSeams::inert()
    };
    assert!(
        fix(UAC_DISABLED_ID, &mock, &cfg, &paths, &verify_seams)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn uac_fix_aborts_before_write_when_backup_fails() {
    let dir = TempDir::new("uac_backup_fail");
    // Point backup_dir at an existing regular file so RegBackupManager cannot use it.
    let blocking_file = dir.write_file("not_a_dir", b"block");
    let paths = UacPolPaths::new(
        dir.join("Machine.pol"),
        dir.join("User.pol"),
        blocking_file,
        dir.create_dir("Windows"),
    );
    let reg = uac_store(Some(0));
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(reg.clone())),
        ..UacPolSeams::inert()
    };
    assert!(
        fix(
            UAC_DISABLED_ID,
            &MockCommandRunner::new(),
            &ModuleConfig::default(),
            &paths,
            &seams,
        )
        .await
        .is_err()
    );
    assert!(reg.recorded_writes().is_empty());
    assert_eq!(
        reg.get_value_sync(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64),
        Some(RegData::Dword(0))
    );
}

#[tokio::test]
async fn registry_pol_scan_handles_missing_valid_empty_corrupt_and_unreadable() {
    let dir = TempDir::new("pol_scan");
    let paths = sandbox_paths(&dir);
    let mock = MockCommandRunner::new();
    let fs = MockPolicyFs::new();
    let seams = UacPolSeams {
        policy_fs: Some(fs.clone()),
        ..UacPolSeams::inert()
    };

    // Missing files are normal.
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert!(unchecked.notes().is_empty());

    // Valid PReg header on Machine, 0-byte on User -> flags only User.
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        PREG_HEADER,
    );
    dir.write_file(r"Windows\System32\GroupPolicy\User\Registry.pol", b"");
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, POL_USER_CORRUPT_ID);
    assert_eq!(issues[0].risk_score, RiskScore::High);
    assert!(!issues[0].is_selected);
    assert!(!issues[0].requires_reboot);
    assert_eq!(
        issues[0].effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
    assert!(issues[0].title.contains("0 bytes"));
    assert!(unchecked.notes().is_empty());

    // Corrupt header on Machine (<8 bytes) and unreadable on User.
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        b"BADHDR",
    );
    fs.fail_read(&paths.user_pol, "permission denied");
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, POL_MACHINE_CORRUPT_ID);
    assert!(issues[0].title.contains("corrupt header"));
    assert_eq!(unchecked.notes(), vec![POL_NOT_CHECKED.to_string()]);
}

#[tokio::test]
async fn registry_pol_fix_quarantines_runs_gpupdate_and_verifies_gone_or_valid() {
    let dir = TempDir::new("pol_fix");
    let paths = sandbox_paths(&dir);
    let corrupt_bytes = b"CORRUPT_DATA_1234";
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        corrupt_bytes,
    );
    dir.write_file(r"Windows\System32\GroupPolicy\User\Registry.pol", b"");

    let fs = MockPolicyFs::new();
    let seams = UacPolSeams {
        policy_fs: Some(fs.clone()),
        ..UacPolSeams::inert()
    };
    let mock = MockCommandRunner::new();
    mock.add_response("gpupdate.exe /force", CmdOutput::ok(""));

    // Machine: quarantined and removed cleanly.
    let msg = fix(
        POL_MACHINE_CORRUPT_ID,
        &mock,
        &ModuleConfig::default(),
        &paths,
        &seams,
    )
    .await
    .unwrap();
    assert!(msg.contains("removed"), "{msg}");
    assert!(!paths.machine_pol.exists());
    assert!(mock.executed().contains(&"gpupdate.exe /force".to_string()));
    let bak_files: Vec<_> = std::fs::read_dir(&paths.backup_dir)
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(bak_files.len(), 1);
    assert_eq!(
        std::fs::read(bak_files[0].path()).unwrap(),
        corrupt_bytes.as_slice()
    );

    // User: recreated with valid PReg header during repair -> passes read-back!
    fs.recreate_on_remove(&paths.user_pol, PREG_HEADER.to_vec());
    let user_msg = fix(
        POL_USER_CORRUPT_ID,
        &mock,
        &ModuleConfig::default(),
        &paths,
        &seams,
    )
    .await
    .unwrap();
    assert!(
        user_msg.contains("recreated with a valid PReg header"),
        "{user_msg}"
    );
    assert_eq!(std::fs::read(&paths.user_pol).unwrap(), PREG_HEADER);

    // If a corrupt file reappears after removal -> verification returns Err.
    dir.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        b"STILL_BAD",
    );
    fs.recreate_on_remove(&paths.machine_pol, b"BAD_AGAIN".to_vec());
    let err = fix(
        POL_MACHINE_CORRUPT_ID,
        &mock,
        &ModuleConfig::default(),
        &paths,
        &seams,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("still empty or has an invalid header"),
        "{err}"
    );

    // If removal fails -> error preserves quarantine path.
    dir.write_file(
        r"Windows\System32\GroupPolicy\User\Registry.pol",
        b"LOCKED_BAD",
    );
    fs.fail_remove(&paths.user_pol, "sharing violation");
    let err = fix(
        POL_USER_CORRUPT_ID,
        &mock,
        &ModuleConfig::default(),
        &paths,
        &seams,
    )
    .await
    .unwrap_err();
    assert!(err.contains("Quarantine copy saved at"), "{err}");
    assert!(paths.user_pol.exists());
}

#[tokio::test]
async fn registry_pol_fix_surfaces_gpupdate_warning_when_file_is_gone() {
    let dir = TempDir::new("pol_gpupdate_fail");
    let paths = sandbox_paths(&dir);
    dir.write_file(r"Windows\System32\GroupPolicy\Machine\Registry.pol", b"BAD");
    let mock = MockCommandRunner::new();
    mock.add_response(
        "gpupdate.exe /force",
        CmdOutput::failed(1, "policy refresh blocked"),
    );
    let seams = UacPolSeams {
        policy_fs: Some(MockPolicyFs::new()),
        ..UacPolSeams::inert()
    };
    let msg = fix(
        POL_MACHINE_CORRUPT_ID,
        &mock,
        &ModuleConfig::default(),
        &paths,
        &seams,
    )
    .await
    .unwrap();
    assert!(msg.contains("removed"), "{msg}");
    assert!(msg.contains("gpupdate /force exited with code 1"), "{msg}");
}

#[test]
fn parses_real_security_center_av_fixture_and_ignores_defender() {
    let AvQueryResult::Products(products) = parse_av_products_json(AV_PRODUCTS_FIXTURE).unwrap()
    else {
        panic!("expected Products from real fixture");
    };
    assert_eq!(products.len(), 1);
    assert_eq!(products[0].display_name, "Windows Defender");
    assert!(is_builtin_defender(&products[0]));

    let roots = KnownRoots::from_windows_root(Path::new(r"C:\Windows"));
    let probe = MockPathExistence::new(&[]);
    let orphaned = find_orphaned_av_products(&products, &roots, &|_| DRIVE_FIXED, &probe);
    assert!(orphaned.is_empty());
}

#[tokio::test]
async fn orphaned_av_skips_server_missing_namespace_and_records_not_checked_on_failure() {
    let dir = TempDir::new("av_errors");
    let paths = sandbox_paths(&dir);
    let seams = UacPolSeams {
        path_probe: Some(Arc::new(MockPathExistence::new(&[]))),
        ..UacPolSeams::inert()
    };

    // Windows Server / missing SecurityCenter2 namespace -> skip cleanly.
    let mock_server = MockCommandRunner::new();
    mock_server.add_response(
        "AntiVirusProduct",
        CmdOutput::ok(
            r#"{"ok":false,"namespace_missing":true,"error_id":"HRESULT 0x8004100e","error":"Ungültiger Namespace"}"#,
        ),
    );
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock_server,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert!(unchecked.notes().is_empty());

    // Non-zero exit code -> not_checked (never healthy).
    let mock_exit = MockCommandRunner::new();
    mock_exit.add_response(
        "AntiVirusProduct",
        CmdOutput::failed(1, "PowerShell failed"),
    );
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock_exit,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert_eq!(unchecked.notes(), vec![ORPHANED_AV_NOT_CHECKED.to_string()]);

    // Unexpected CIM error JSON -> not_checked.
    let mock_err = MockCommandRunner::new();
    mock_err.add_response(
        "AntiVirusProduct",
        CmdOutput::ok(
            r#"{"ok":false,"namespace_missing":false,"error_id":"AccessDenied","error":"Access denied"}"#,
        ),
    );
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock_err,
        &ModuleConfig::default(),
        &paths,
        &|_| DRIVE_FIXED,
        &seams,
        &unchecked,
    )
    .await;
    assert!(issues.is_empty());
    assert_eq!(unchecked.notes(), vec![ORPHANED_AV_NOT_CHECKED.to_string()]);
}

#[tokio::test]
async fn orphaned_av_flags_only_missing_local_fixed_third_party_registrations() {
    let dir = TempDir::new("av_filter");
    let mut paths = sandbox_paths(&dir);
    paths.windows_root = PathBuf::from(r"C:\Windows");

    let json = r#"{
      "ok": true,
      "namespace_missing": false,
      "products": [
        {
          "display_name": "Windows Defender",
          "instance_guid": "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}",
          "product_state": 397568,
          "path_to_signed_product_exe": "windowsdefender://",
          "path_to_signed_reporting_exe": "%ProgramFiles%\\Windows Defender\\MsMpeng.exe"
        },
        {
          "display_name": "Active AV",
          "instance_guid": "{11111111-1111-1111-1111-111111111111}",
          "product_state": 266240,
          "path_to_signed_product_exe": "C:\\Program Files\\ActiveAV\\ui.exe",
          "path_to_signed_reporting_exe": "C:\\Program Files\\ActiveAV\\missing_rep.exe"
        },
        {
          "display_name": "Network AV",
          "instance_guid": "{22222222-2222-2222-2222-222222222222}",
          "product_state": 266240,
          "path_to_signed_product_exe": "Z:\\NetAV\\ui.exe",
          "path_to_signed_reporting_exe": ""
        },
        {
          "display_name": "Removable AV",
          "instance_guid": "{33333333-3333-3333-3333-333333333333}",
          "product_state": 266240,
          "path_to_signed_product_exe": "E:\\UsbAV\\ui.exe",
          "path_to_signed_reporting_exe": ""
        },
        {
          "display_name": "Locked AV",
          "instance_guid": "{44444444-4444-4444-4444-444444444444}",
          "product_state": 266240,
          "path_to_signed_product_exe": "C:\\Program Files\\LockedAV\\ui.exe",
          "path_to_signed_reporting_exe": ""
        },
        {
          "display_name": "Unknown Env AV",
          "instance_guid": "{55555555-5555-5555-5555-555555555555}",
          "product_state": 266240,
          "path_to_signed_product_exe": "%CUSTOM_AV_DIR%\\ui.exe",
          "path_to_signed_reporting_exe": ""
        },
        {
          "display_name": "Empty Path AV",
          "instance_guid": "{66666666-6666-6666-6666-666666666666}",
          "product_state": 262144,
          "path_to_signed_product_exe": "",
          "path_to_signed_reporting_exe": ""
        },
        {
          "display_name": "Stale O'Brien AV",
          "instance_guid": "{77777777-7777-7777-7777-777777777777}",
          "product_state": 266240,
          "path_to_signed_product_exe": "\"C:\\Program Files\\OldAV\\av.exe\" --tray",
          "path_to_signed_reporting_exe": "%ProgramFiles%\\OldAV\\rep.exe"
        }
      ]
    }"#;

    let mock = MockCommandRunner::new();
    mock.add_response("AntiVirusProduct", CmdOutput::ok(json));

    let probe = MockPathExistence::new(&[
        (r"C:\Program Files\ActiveAV\ui.exe", PathProbe::Exists),
        (r"C:\Program Files\LockedAV\ui.exe", PathProbe::Unknown),
        (r"C:\Program Files\OldAV\av.exe", PathProbe::Missing),
        (r"C:\Program Files\OldAV\rep.exe", PathProbe::Missing),
    ]);
    let drives = |letter: char| match letter {
        'C' => DRIVE_FIXED,
        'Z' => 4, // network
        'E' => 2, // removable
        _ => 1,   // missing
    };
    let seams = UacPolSeams {
        path_probe: Some(Arc::new(probe)),
        ..UacPolSeams::inert()
    };
    let unchecked = Unchecked::default();
    let issues = scan(
        &mock,
        &ModuleConfig::default(),
        &paths,
        &drives,
        &seams,
        &unchecked,
    )
    .await;

    assert!(unchecked.notes().is_empty());
    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert_eq!(issue.id, ORPHANED_AV_ID);
    assert!(issue.advice_only);
    assert!(!issue.is_selected);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.technical_details.contains("Stale O'Brien AV"));
    assert!(!issue.technical_details.contains("Active AV"));
    assert!(!issue.technical_details.contains("Network AV"));
    assert!(!issue.technical_details.contains("Removable AV"));
    assert!(!issue.technical_details.contains("Locked AV"));
    assert!(!issue.technical_details.contains("Unknown Env AV"));
    assert!(!issue.technical_details.contains("Empty Path AV"));
    assert!(!issue.technical_details.contains("Windows Defender"));
    assert!(
        issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)),
        "{:?}",
        issue.fix_steps
    );
    assert!(!handles_issue(ORPHANED_AV_ID));
    assert!(
        fix(
            ORPHANED_AV_ID,
            &mock,
            &ModuleConfig::default(),
            &paths,
            &seams
        )
        .await
        .is_err()
    );
}

#[test]
fn av_issue_quotes_guid_safely_and_uses_info_severity_when_off() {
    let orphaned = [OrphanedAvProduct {
        product: AvProduct {
            display_name: "Legacy AV".to_string(),
            instance_guid: "{BAD'GUID}".to_string(),
            product_state: Some(0x040000), // Off
            path_to_signed_product_exe: r"C:\Program Files\LegacyAV\av.exe".to_string(),
            path_to_signed_reporting_exe: String::new(),
        },
        missing_paths: vec![PathBuf::from(r"C:\Program Files\LegacyAV\av.exe")],
    }];
    let issue = build_orphaned_av_issue(&orphaned);
    assert_eq!(issue.severity, Severity::Info);
    assert!(
        issue.fix_steps.iter().any(|s| s.contains("'{BAD''GUID}'")),
        "expected ps_single_quoted GUID in {:?}",
        issue.fix_steps
    );
}

#[test]
fn std_policy_fs_and_path_probe_handle_temp_files_and_directories() {
    let dir = TempDir::new("uac_pol_std_fs");
    let sub = dir.create_dir("subdir");
    let file = dir.write_file("valid.pol", PREG_HEADER);
    let missing = dir.join("missing.pol");

    let fs = StdPolicyFs;
    assert_eq!(fs.read_pol(&missing).unwrap(), PolFileRead::Missing);
    assert!(evaluate_pol_file(&fs.read_pol(&file).unwrap()).is_none());
    assert!(
        fs.read_pol(&sub).is_err(),
        "directory must return Err (not_checked), never corrupt"
    );

    let probe = StdPathExistence;
    assert_eq!(probe.probe(&file), PathProbe::Exists);
    assert_eq!(probe.probe(&sub), PathProbe::Missing);
    assert_eq!(probe.probe(&missing), PathProbe::Missing);
}

#[cfg(windows)]
#[test]
fn std_policy_fs_rejects_junction_parent_and_leaf_without_touching_target() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let dir = TempDir::new("uac_pol_junction");
    let victim = dir.create_dir("victim");
    let victim_pol = victim.join("Registry.pol");
    std::fs::write(&victim_pol, b"BADPOL").unwrap();

    let parent_junc = dir.join("parent_link");
    let made = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&parent_junc)
        .arg(&victim)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap();
    assert!(made.status.success());

    let real_parent = dir.create_dir("real_parent");
    let leaf_junc = real_parent.join("Registry.pol");
    let made_leaf = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&leaf_junc)
        .arg(&victim)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap();
    assert!(made_leaf.status.success());

    let fs = StdPolicyFs;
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
        assert!(fs.read_pol(&target).is_err(), "read_pol case={case}");
        assert!(fs.read_all(&target).is_err(), "read_all case={case}");
        assert!(fs.remove_file(&target).is_err(), "remove_file case={case}");
    }

    // Non-link missing parent still reports Missing cleanly and removes as no-op.
    let absent = dir.join(r"no_such_parent\Registry.pol");
    assert_eq!(fs.read_pol(&absent).unwrap(), PolFileRead::Missing);
    assert!(fs.remove_file(&absent).is_ok());

    assert_eq!(std::fs::read(&victim_pol).unwrap(), b"BADPOL");

    let _ = std::fs::remove_dir(&leaf_junc);
    let _ = std::fs::remove_dir(&parent_junc);
}
