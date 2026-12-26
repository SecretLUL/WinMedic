use super::*;
use crate::utils::cmd::MockCommandRunner;
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::{HashMap, HashSet};

fn drives() -> DriveTypeSource {
    Arc::new(|l| match l.to_ascii_uppercase() {
        'C' | 'D' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    })
}
fn env_profile(profile: &str) -> EnvLookup {
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert("userprofile".into(), profile.to_string());
    map.insert("appdata".into(), format!(r"{profile}\AppData\Roaming"));
    Arc::new(move |n| map.get(&n.to_ascii_lowercase()).cloned())
}
fn probe_sets(existing: &[&str], denied: &[&str]) -> PathProbe {
    let ok: HashSet<String> = existing.iter().map(|s| normalize_path_str(s)).collect();
    let no: HashSet<String> = denied.iter().map(|s| normalize_path_str(s)).collect();
    Arc::new(move |p| {
        let k = normalize_path_str(&p.to_string_lossy());
        if no.contains(&k) {
            PathState::Inaccessible
        } else if ok.contains(&k) {
            PathState::Exists
        } else {
            PathState::Missing
        }
    })
}
fn make_mod(s: InMemoryRegistryStore, ok: &[&str], backup: bool) -> ShellFoldersModule {
    ShellFoldersModule::with_runner(
        ModuleConfig {
            auto_backup_registry: backup,
            ..ModuleConfig::default()
        },
        Arc::new(MockCommandRunner::new()),
    )
    .with_registry(Arc::new(s))
    .with_drive_type(drives())
    .with_env_lookup(env_profile(r"C:\Users\Alice"))
    .with_path_probe(probe_sets(ok, &[r"D:\Locked\Downloads"]))
}

#[test]
fn env_expansion_and_safety_filters() {
    let env = env_profile(r"C:\Users\Alice");
    assert_eq!(
        expand_env_vars(r"%USERPROFILE%\Desktop", &*env),
        Some(PathBuf::from(r"C:\Users\Alice\Desktop"))
    );
    assert_eq!(expand_env_vars(r"%NO_SUCH%\Desktop", &*env), None);

    let (d, p) = (
        drives(),
        probe_sets(
            &[
                r"C:\Users\Alice\Desktop",
                r"C:\Users\Alice\Downloads",
                r"C:\Users\Alice\OneDrive",
            ],
            &[r"D:\Locked\Downloads"],
        ),
    );
    let (desk, dl) = (MONITORED_SHELL_FOLDERS[0], MONITORED_SHELL_FOLDERS[2]);
    for (spec, raw) in [
        (desk, r"%USERPROFILE%\Desktop"),
        (desk, r"\\fileserver\Alice\Desktop"),
        (dl, r"Z:\Alice\Downloads"),
        (dl, r"E:\Downloads"),
        (desk, r"%USERPROFILE%\OneDrive\Desktop"),
        (dl, r"D:\Locked\Downloads"),
    ] {
        assert!(
            evaluate_shell_folder(spec, raw, &*env, &*d, &*p).is_none(),
            "{raw}"
        );
    }
    assert!(
        evaluate_shell_folder(dl, r"D:\Old\Downloads", &*env, &*d, &*p)
            .unwrap()
            .can_restore_default
    );
}

#[tokio::test]
async fn scan_classification_and_missing_default() {
    let dl_guid = "{374DE290-123F-4565-9164-39C4925E467B}";
    let s = InMemoryRegistryStore::new();
    s.insert_sz(USER_SHELL_FOLDERS_KEY, dl_guid, r"D:\Gone\Downloads");
    s.insert_expand_sz(USER_SHELL_FOLDERS_KEY, "Desktop", r"%USERPROFILE%\Desktop");
    s.insert_sz(USER_SHELL_FOLDERS_KEY, "AppData", r"D:\Gone\Roaming");

    let issues = make_mod(
        s,
        &[
            r"C:\Users\Alice\Downloads",
            r"C:\Users\Alice\AppData\Roaming",
        ],
        true,
    )
    .scan(None)
    .await
    .unwrap();
    assert_eq!(issues.len(), 3);
    assert!(
        issues
            .iter()
            .find(|i| i.id == "shell_folder_desktop")
            .unwrap()
            .advice_only
    );
    let dl = issues
        .iter()
        .find(|i| i.id == "shell_folder_downloads")
        .unwrap();
    assert!(!dl.advice_only && dl.risk_score == RiskScore::High && !dl.is_selected);
    assert_eq!(
        dl.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );

    let both = InMemoryRegistryStore::new();
    both.insert_sz(USER_SHELL_FOLDERS_KEY, dl_guid, r"D:\Old\Downloads");
    let mm = make_mod(both.clone(), &[r"C:\Users\Alice"], true);
    assert!(mm.scan(None).await.unwrap()[0].advice_only);
    assert!(mm.fix("shell_folder_downloads", None).await.is_err());
    assert!(both.recorded_writes().is_empty());
}

#[tokio::test]
async fn fix_backup_fail_closed_readback_and_repair_status() {
    let dl_guid = "{374DE290-123F-4565-9164-39C4925E467B}";
    let bdir = TempDir::new("shell_folders_fix_ok");
    let s = InMemoryRegistryStore::new();
    s.insert_sz(USER_SHELL_FOLDERS_KEY, dl_guid, r"D:\Old\Downloads");
    make_mod(s.clone(), &[r"C:\Users\Alice\Downloads"], true)
        .with_backup_dir(bdir.path().to_path_buf())
        .fix("shell_folder_downloads", None)
        .await
        .unwrap();
    assert_eq!(
        RegBackupManager::with_dir(bdir.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
    assert_eq!(
        s.get_value_sync(USER_SHELL_FOLDERS_KEY, dl_guid, RegView::Default),
        Some(RegData::ExpandSz(r"%USERPROFILE%\Downloads".into()))
    );

    // Backup failure aborts without writing; sticky write fails read-back.
    let bf = TempDir::new("shell_folders_backup_fail");
    let sf = InMemoryRegistryStore::new();
    sf.insert_sz(USER_SHELL_FOLDERS_KEY, "Desktop", r"D:\Gone\Desktop");
    sf.fail_exports_matching("user shell folders", "Access denied");
    assert!(
        make_mod(sf.clone(), &[r"C:\Users\Alice\Desktop"], true)
            .with_backup_dir(bf.path().to_path_buf())
            .fix("shell_folder_desktop", None)
            .await
            .is_err()
    );
    assert!(sf.recorded_writes().is_empty());

    let rb = InMemoryRegistryStore::new();
    rb.insert_sz(USER_SHELL_FOLDERS_KEY, "Desktop", r"D:\Gone\Desktop");
    rb.make_write_sticky(USER_SHELL_FOLDERS_KEY, Some("Desktop"), RegView::Default);
    assert!(
        make_mod(rb, &[r"C:\Users\Alice\Desktop"], false)
            .fix("shell_folder_desktop", None)
            .await
            .is_err()
    );

    // No-op repair returns NothingToRemove without writing.
    let noop = InMemoryRegistryStore::new();
    noop.insert_expand_sz(USER_SHELL_FOLDERS_KEY, dl_guid, r"%USERPROFILE%\Downloads");
    let res = make_mod(noop.clone(), &[r"C:\Users\Alice\Downloads"], false)
        .repair("shell_folder_downloads", None)
        .await
        .unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)) && noop.recorded_writes().is_empty());
}
