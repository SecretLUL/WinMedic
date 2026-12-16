use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::{HashMap, HashSet};

fn fixed_c_and_d() -> DriveTypeSource {
    Arc::new(|letter| match letter.to_ascii_uppercase() {
        'C' | 'D' => DRIVE_FIXED,
        'E' => 2, // DRIVE_REMOVABLE (USB)
        'Z' => 4, // DRIVE_REMOTE (mapped network drive)
        _ => 1,   // DRIVE_NO_ROOT_DIR (absent drive)
    })
}

fn env_with_profile(profile: &str) -> EnvLookup {
    let mut map = HashMap::new();
    map.insert("userprofile".to_string(), profile.to_string());
    map.insert(
        "localappdata".to_string(),
        format!(r"{profile}\AppData\Local"),
    );
    map.insert("appdata".to_string(), format!(r"{profile}\AppData\Roaming"));
    Arc::new(move |name| map.get(&name.to_ascii_lowercase()).cloned())
}

fn probe_from_sets(existing: &[&str], inaccessible: &[&str]) -> PathProbe {
    let ok_set: HashSet<String> = existing.iter().map(|s| normalize_path_str(s)).collect();
    let denied_set: HashSet<String> = inaccessible.iter().map(|s| normalize_path_str(s)).collect();
    Arc::new(move |path| {
        let key = normalize_path_str(&path.to_string_lossy());
        if denied_set.contains(&key) {
            PathState::Inaccessible
        } else if ok_set.contains(&key) {
            PathState::Exists
        } else {
            PathState::Missing
        }
    })
}

fn reg_val(name: &str, kind: &str, data: &str) -> RegValue {
    RegValue {
        name: name.to_string(),
        kind: kind.to_string(),
        data: data.to_string(),
    }
}

fn valid_utf16_reg_export(key: &str) -> Vec<u8> {
    let text = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{key}]\r\n\"Desktop\"=hex(2):25,00\r\n"
    );
    let mut bytes = vec![0xFFu8, 0xFEu8];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

#[test]
fn env_var_expansion_handles_standard_and_rejects_unknown_vars() {
    let env = env_with_profile(r"C:\Users\Alice");
    assert_eq!(
        expand_env_vars(r"%USERPROFILE%\Desktop", &*env),
        Some(PathBuf::from(r"C:\Users\Alice\Desktop"))
    );
    assert_eq!(
        expand_env_vars(r"%userprofile%\AppData\Roaming", &*env),
        Some(PathBuf::from(r"C:\Users\Alice\AppData\Roaming"))
    );
    // Unknown or unclosed variable fails safe (None -> never flagged)
    assert_eq!(expand_env_vars(r"%NO_SUCH_VAR%\Desktop", &*env), None);
    assert_eq!(expand_env_vars(r"%USERPROFILE\Desktop", &*env), None);
    assert_eq!(expand_env_vars("", &*env), None);
}

#[test]
fn safety_filters_never_flag_shares_mapped_removable_absent_unexpanded_inaccessible_or_onedrive() {
    let env = env_with_profile(r"C:\Users\Alice");
    let drives = fixed_c_and_d();
    let probe = probe_from_sets(
        &[
            r"C:\Users\Alice\Desktop",
            r"C:\Users\Alice\OneDrive",
            r"C:\Users\Alice\OneDrive - Contoso",
        ],
        &[r"D:\LockedBitLocker\Downloads"],
    );
    let desktop = MONITORED_SHELL_FOLDERS[0];
    let downloads = MONITORED_SHELL_FOLDERS[2];

    // 1. Valid unexpanded path whose target exists
    assert!(
        evaluate_shell_folder(desktop, r"%USERPROFILE%\Desktop", &*env, &*drives, &*probe)
            .is_none()
    );
    // 2. Unexpanded unknown env var
    assert!(
        evaluate_shell_folder(desktop, r"%CORP_HOME%\Desktop", &*env, &*drives, &*probe).is_none()
    );
    // 3. Network share (UNC)
    assert!(
        evaluate_shell_folder(
            desktop,
            r"\\fileserver\users\Alice\Desktop",
            &*env,
            &*drives,
            &*probe
        )
        .is_none()
    );
    // 4. Mapped network drive (Z: = DRIVE_REMOTE)
    assert!(
        evaluate_shell_folder(downloads, r"Z:\Alice\Downloads", &*env, &*drives, &*probe).is_none()
    );
    // 5. Removable USB drive (E: = DRIVE_REMOVABLE)
    assert!(evaluate_shell_folder(downloads, r"E:\Downloads", &*env, &*drives, &*probe).is_none());
    // 6. Absent drive letter (X: = DRIVE_NO_ROOT_DIR)
    assert!(evaluate_shell_folder(downloads, r"X:\Downloads", &*env, &*drives, &*probe).is_none());
    // 7. OneDrive personal and corporate placeholder paths when OneDrive root exists
    assert!(
        evaluate_shell_folder(
            desktop,
            r"%USERPROFILE%\OneDrive\Desktop",
            &*env,
            &*drives,
            &*probe
        )
        .is_none(),
        "OneDrive placeholder under existing root must not be flagged"
    );
    assert!(
        evaluate_shell_folder(
            desktop,
            r"C:\Users\Alice\OneDrive - Contoso\Desktop",
            &*env,
            &*drives,
            &*probe
        )
        .is_none(),
        "OneDrive Business placeholder under existing root must not be flagged"
    );
    // 8. Inaccessible path (locked volume / ACL error)
    assert!(
        evaluate_shell_folder(
            downloads,
            r"D:\LockedBitLocker\Downloads",
            &*env,
            &*drives,
            &*probe
        )
        .is_none()
    );
}

#[test]
fn flags_dead_path_on_local_fixed_drive_including_deleted_onedrive_root() {
    let env = env_with_profile(r"C:\Users\Alice");
    let drives = fixed_c_and_d();
    let probe = probe_from_sets(
        &[
            r"C:\Users\Alice",
            r"C:\Users\Alice\Downloads",
            r"C:\Users\Alice\Desktop",
        ],
        &[],
    );
    let downloads = MONITORED_SHELL_FOLDERS[2];
    let desktop = MONITORED_SHELL_FOLDERS[0];

    let dead = evaluate_shell_folder(
        downloads,
        r"D:\OldFolder\Downloads",
        &*env,
        &*drives,
        &*probe,
    )
    .expect("missing path on fixed drive D: must be flagged");
    assert!(dead.can_restore_default);
    assert_eq!(dead.expanded_path, PathBuf::from(r"D:\OldFolder\Downloads"));

    // OneDrive path whose OneDrive root itself is gone on a fixed drive -> flagged.
    let dead_od = evaluate_shell_folder(
        desktop,
        r"D:\RemovedOneDrive\OneDrive\Desktop",
        &*env,
        &*drives,
        &*probe,
    )
    .expect("OneDrive path whose root is completely missing on fixed drive is dead");
    assert!(dead_od.can_restore_default);
}

#[tokio::test]
async fn scan_emits_opt_in_repair_for_redirected_dead_folder_and_advice_for_missing_default() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![
            // Dead custom redirect with existing default -> opt-in High-risk unticked Phase 2 repair
            reg_val(
                "{374DE290-123F-4565-9164-39C4925E467B}",
                "REG_SZ",
                r"D:\DeletedDrive\Downloads",
            ),
            // Already set to canonical default, but folder deleted on disk -> advice-only
            reg_val("Desktop", "REG_EXPAND_SZ", r"%USERPROFILE%\Desktop"),
            // Healthy folder -> zero finding
            reg_val("Personal", "REG_EXPAND_SZ", r"%USERPROFILE%\Documents"),
            // Critical AppData dead redirect with existing default -> Critical, High risk, unticked
            reg_val("AppData", "REG_SZ", r"D:\Gone\Roaming"),
        ]),
    );

    let module = ShellFoldersModule::with_runner(ModuleConfig::default(), mock)
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(
            &[
                r"C:\Users\Alice\Documents",
                r"C:\Users\Alice\Downloads",
                r"C:\Users\Alice\AppData\Roaming",
            ],
            &[],
        ));

    let issues = module.scan(None).await.unwrap();
    assert!(module.not_checked().is_empty());
    assert_eq!(issues.len(), 3);

    let desktop = issues
        .iter()
        .find(|i| i.id == "shell_folder_desktop")
        .expect("missing default Desktop");
    assert!(
        desktop.advice_only,
        "already-default missing folder must be advice-only"
    );
    assert!(!desktop.is_selected);
    assert!(desktop.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));

    let downloads = issues
        .iter()
        .find(|i| i.id == "shell_folder_downloads")
        .expect("dead redirected Downloads");
    assert!(!downloads.advice_only);
    assert_eq!(downloads.severity, Severity::Warning);
    assert_eq!(downloads.risk_score, RiskScore::High);
    assert!(
        !downloads.is_selected,
        "High-risk restore must start unticked"
    );
    assert!(downloads.requires_reboot);
    assert_eq!(
        downloads.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );

    let appdata = issues
        .iter()
        .find(|i| i.id == "shell_folder_appdata")
        .expect("dead redirected AppData");
    assert_eq!(appdata.severity, Severity::Critical);
    assert_eq!(appdata.risk_score, RiskScore::High);
    assert!(!appdata.is_selected);
}

#[tokio::test]
async fn scan_records_unchecked_when_registry_unreadable() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(USER_SHELL_FOLDERS_KEY, Err("Access is denied".to_string()));
    let module = ShellFoldersModule::with_runner(ModuleConfig::default(), mock)
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[], &[]));

    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty());
    assert_eq!(module.not_checked().len(), 1);
}

#[tokio::test]
async fn fix_backs_up_hkcu_key_writes_reg_expand_sz_and_verifies_readback() {
    let backup_dir = TempDir::new("shell_folders_fix_ok");
    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![reg_val(
            "{374DE290-123F-4565-9164-39C4925E467B}",
            "REG_SZ",
            r"D:\Old\Downloads",
        )]),
    );
    mock.add_written_file(
        "reg.exe export",
        2,
        valid_utf16_reg_export(
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ),
    );
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(
            "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\r\n    {374DE290-123F-4565-9164-39C4925E467B}    REG_EXPAND_SZ    %USERPROFILE%\\Downloads\r\n",
        ),
    );

    let module = ShellFoldersModule::with_runner(ModuleConfig::default(), mock.clone())
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[r"C:\Users\Alice\Downloads"], &[]))
        .with_backup_dir(backup_dir.path().to_path_buf());

    let msg = module.fix("shell_folder_downloads", None).await.unwrap();
    assert!(msg.contains("%USERPROFILE%\\Downloads"), "{msg}");
    assert!(msg.contains("REG_EXPAND_SZ verified"), "{msg}");

    let backups = RegBackupManager::with_dir(backup_dir.path().to_path_buf()).list_backups();
    assert_eq!(
        backups.len(),
        1,
        "HKCU User Shell Folders must be backed up"
    );
    assert_eq!(backups[0].key_path, USER_SHELL_FOLDERS_KEY);

    let cmds = mock.executed();
    assert!(cmds.iter().any(|c| {
        c.contains("reg.exe add")
            && c.contains("/v {374DE290-123F-4565-9164-39C4925E467B}")
            && c.contains("/t REG_EXPAND_SZ")
            && c.contains("/d %USERPROFILE%\\Downloads")
    }));
}

#[tokio::test]
async fn fix_aborts_if_backup_fails_and_fails_honestly_on_readback_mismatch() {
    // 1. Backup fails -> must abort without running reg add
    let backup_dir = TempDir::new("shell_folders_backup_fail");
    let mock_fail = Arc::new(MockCommandRunner::new());
    mock_fail.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![reg_val("Desktop", "REG_SZ", r"D:\Gone\Desktop")]),
    );
    mock_fail.add_response("reg.exe export", CmdOutput::failed(5, "Access denied"));

    let module_fail = ShellFoldersModule::with_runner(ModuleConfig::default(), mock_fail.clone())
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[r"C:\Users\Alice\Desktop"], &[]))
        .with_backup_dir(backup_dir.path().to_path_buf());

    let err = module_fail
        .fix("shell_folder_desktop", None)
        .await
        .unwrap_err();
    assert!(err.contains("backup"), "{err}");
    assert!(
        !mock_fail
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe add"))
    );

    // 2. Read-back returns REG_SZ instead of REG_EXPAND_SZ or stale path -> fails honestly
    let mock_rb = Arc::new(MockCommandRunner::new());
    mock_rb.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![reg_val("Desktop", "REG_SZ", r"D:\Gone\Desktop")]),
    );
    mock_rb.add_response("reg.exe add", CmdOutput::ok(""));
    mock_rb.add_response(
        "reg.exe query",
        CmdOutput::ok(
            "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\r\n    Desktop    REG_SZ    D:\\Gone\\Desktop\r\n",
        ),
    );
    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module_rb = ShellFoldersModule::with_runner(cfg, mock_rb)
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[r"C:\Users\Alice\Desktop"], &[]));

    let err_rb = module_rb
        .fix("shell_folder_desktop", None)
        .await
        .unwrap_err();
    assert!(err_rb.contains("Verification failed"), "{err_rb}");
}

#[tokio::test]
async fn dead_redirect_whose_default_folder_is_also_missing_is_advice_only_and_fix_aborts() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![reg_val(
            "{374DE290-123F-4565-9164-39C4925E467B}",
            "REG_SZ",
            r"D:\OldDrive\Downloads",
        )]),
    );

    // Neither D:\OldDrive\Downloads nor C:\Users\Alice\Downloads exists on disk.
    let module = ShellFoldersModule::with_runner(ModuleConfig::default(), mock.clone())
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[r"C:\Users\Alice"], &[]));

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    let issue = &issues[0];
    assert!(
        issue.advice_only,
        "must be advice-only when canonical default folder is also missing"
    );
    assert!(!issue.is_selected);
    assert!(
        issue.description.contains("also missing on disk"),
        "description must explain default folder is also missing: {}",
        issue.description
    );
    assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));

    // Calling fix() directly must abort cleanly without touching the registry.
    let err = module
        .fix("shell_folder_downloads", None)
        .await
        .unwrap_err();
    assert!(err.contains("does not exist on disk"), "{err}");
    assert!(
        mock.executed().is_empty(),
        "must not run reg.exe when default target is missing: {:?}",
        mock.executed()
    );
}

#[test]
fn advice_wording_distinguishes_unresolvable_userprofile_from_already_default() {
    let empty_env: EnvLookup = Arc::new(|_| None);
    let drives = fixed_c_and_d();
    let probe = probe_from_sets(&[], &[]);
    let desktop = MONITORED_SHELL_FOLDERS[0];

    let dead = evaluate_shell_folder(
        desktop,
        r"D:\Deleted\Desktop",
        &*empty_env,
        &*drives,
        &*probe,
    )
    .expect("absolute fixed-drive missing path still flags even if %USERPROFILE% is unset");
    assert_eq!(dead.eligibility, RestoreEligibility::NoSafeCanonicalDefault);
    assert!(!dead.can_restore_default);

    let issue = dead_shell_folder_issue("shell_folders", &dead, true);
    assert!(issue.advice_only);
    assert!(
        !issue
            .description
            .contains("already points to its default location"),
        "must not claim already-default when %USERPROFILE% was unresolved: {}",
        issue.description
    );
    assert!(
        issue
            .description
            .contains("canonical default path on a local fixed drive could not be verified"),
        "{}",
        issue.description
    );
}

#[tokio::test]
async fn scan_with_real_tempdir_verifies_existing_vs_missing_folders() {
    let dir = TempDir::new("shell_folders_real_fs");
    let existing_docs = dir.create_dir("Documents");
    let missing_pics = dir.join("MissingPictures");

    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![
            reg_val("Personal", "REG_SZ", &existing_docs.to_string_lossy()),
            reg_val("My Pictures", "REG_SZ", &missing_pics.to_string_lossy()),
        ]),
    );
    let profile_str = dir.path().to_string_lossy().into_owned();
    let module = ShellFoldersModule::with_runner(ModuleConfig::default(), mock)
        .with_drive_type(Arc::new(|_| DRIVE_FIXED))
        .with_env_lookup(env_with_profile(&profile_str));

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].id, "shell_folder_pictures");
}

fn make_repairable_downloads_issue() -> Issue {
    let spec = spec_for_issue("shell_folder_downloads").unwrap();
    let dead = DeadShellFolder {
        spec: *spec,
        raw_value: r"D:\Old\Downloads".to_string(),
        expanded_path: PathBuf::from(r"D:\Old\Downloads"),
        can_restore_default: true,
        eligibility: RestoreEligibility::CanRestoreDefault(PathBuf::from(
            r"C:\Users\Alice\Downloads",
        )),
    };
    let issue = dead_shell_folder_issue("shell_folders", &dead, false);
    assert!(issue.requires_reboot);
    issue
}

#[tokio::test]
async fn repair_noop_cases_return_nothing_to_remove_and_do_not_set_reboot_pending() {
    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let cases: [(&str, Vec<RegValue>, &[&str]); 3] = [
        (
            "already canonical default",
            vec![reg_val(
                "{374DE290-123F-4565-9164-39C4925E467B}",
                "REG_EXPAND_SZ",
                r"%USERPROFILE%\Downloads",
            )],
            &[r"C:\Users\Alice\Downloads"],
        ),
        (
            "redirected target exists",
            vec![reg_val(
                "{374DE290-123F-4565-9164-39C4925E467B}",
                "REG_SZ",
                r"D:\Old\Downloads",
            )],
            &[r"D:\Old\Downloads", r"C:\Users\Alice\Downloads"],
        ),
        (
            "registry value absent",
            Vec::new(),
            &[r"C:\Users\Alice\Downloads"],
        ),
    ];

    for (label, values, existing) in cases {
        let mock = Arc::new(MockCommandRunner::new());
        mock.set_registry_string_values(USER_SHELL_FOLDERS_KEY, Ok(values));
        let module = ShellFoldersModule::with_runner(cfg.clone(), mock.clone())
            .with_drive_type(fixed_c_and_d())
            .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
            .with_path_probe(probe_from_sets(existing, &[]));

        let res = module
            .repair("shell_folder_downloads", None)
            .await
            .unwrap_or_else(|e| panic!("{label}: expected Ok, got {e}"));
        assert!(
            matches!(&res, Repaired::NothingToRemove(_)),
            "{label}: {res:?}"
        );
        let mut issue = make_repairable_downloads_issue();
        issue.record_repair(&Ok(res));
        assert!(issue.is_fixed, "{label}");
        assert!(
            !issue.is_reboot_pending,
            "{label}: no-op repair must not mark reboot pending"
        );
        assert!(issue.nothing_to_remove.is_some(), "{label}");
        assert!(mock.executed().is_empty(), "{label}: {:?}", mock.executed());

        // fix() wrapper also succeeds without mutating the registry.
        let fix_msg = module
            .fix("shell_folder_downloads", None)
            .await
            .unwrap_or_else(|e| panic!("{label}: fix() failed: {e}"));
        assert!(!fix_msg.is_empty(), "{label}");
        assert!(mock.executed().is_empty(), "{label}: {:?}", mock.executed());
    }
}

#[tokio::test]
async fn repair_actual_change_returns_changed_and_sets_reboot_pending() {
    let mock = Arc::new(MockCommandRunner::new());
    mock.set_registry_string_values(
        USER_SHELL_FOLDERS_KEY,
        Ok(vec![reg_val(
            "{374DE290-123F-4565-9164-39C4925E467B}",
            "REG_SZ",
            r"D:\Old\Downloads",
        )]),
    );
    mock.add_response("reg.exe add", CmdOutput::ok(""));
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(
            "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\r\n    {374DE290-123F-4565-9164-39C4925E467B}    REG_EXPAND_SZ    %USERPROFILE%\\Downloads\r\n",
        ),
    );
    let cfg = ModuleConfig {
        auto_backup_registry: false,
        ..ModuleConfig::default()
    };
    let module = ShellFoldersModule::with_runner(cfg, mock)
        .with_drive_type(fixed_c_and_d())
        .with_env_lookup(env_with_profile(r"C:\Users\Alice"))
        .with_path_probe(probe_from_sets(&[r"C:\Users\Alice\Downloads"], &[]));

    let res = module
        .repair("shell_folder_downloads", None)
        .await
        .expect("actual repair succeeds");
    assert!(matches!(&res, Repaired::Changed(_)), "{res:?}");
    let mut issue = make_repairable_downloads_issue();
    issue.record_repair(&Ok(res));
    assert!(!issue.is_fixed);
    assert!(issue.is_reboot_pending);
}
