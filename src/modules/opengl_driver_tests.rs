use super::test_support::*;
use super::*;
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::reg_backup::test_support::{hex7_lines, text_of};
use crate::utils::registry::{InMemoryRegistryStore, RegView, RegistryStore};
use std::sync::Arc;

fn store_for(missing: &[&str]) -> InMemoryRegistryStore {
    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query(&key_query(missing), RegView::Default);
    reg
}

fn reg_for(store: &InMemoryRegistryStore, backup_dir: Option<&std::path::Path>) -> SafeRegistry {
    let mut reg = SafeRegistry::new(Arc::new(store.clone())).with_auto_backup(backup_dir.is_some());
    if let Some(dir) = backup_dir {
        reg = reg.with_backup_dir(dir.to_path_buf());
    }
    reg
}

async fn found(missing: &[&str], store: &Store, backing_up: bool) -> Option<Issue> {
    let mem = store_for(missing);
    let bdir = backing_up.then(|| store.backups());
    finding(
        &reg_for(&mem, bdir.as_deref()),
        &store.store(),
        &card(),
        "devices",
        backing_up,
    )
    .await
    .unwrap()
}

#[test]
fn only_graphics_cards_that_work_are_checked() {
    let device = |problem, driver: &str| PnpDevice {
        problem,
        driver: driver.to_string(),
        ..card()
    };
    let devices = [
        card(),
        device(0, r"{4D36E968-E325-11CE-BFC1-08002BE10318}\0001"),
        // A card that reports a problem, a network adapter, a device
        // without a driver, and keys that are not a driver key.
        device(43, r"{4d36e968-e325-11ce-bfc1-08002be10318}\0002"),
        device(0, r"{4d36e972-e325-11ce-bfc1-08002be10318}\0003"),
        device(0, ""),
        device(0, r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000\UMD"),
        device(0, r"{4d36e968-e325-11ce-bfc1-08002be10318}\00x0"),
    ];
    let checked: Vec<&str> = graphics_cards(&devices)
        .map(|card| card.driver.as_str())
        .collect();
    assert_eq!(
        checked,
        [
            r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
            r"{4D36E968-E325-11CE-BFC1-08002BE10318}\0001"
        ]
    );
}

#[test]
fn only_one_path_into_the_driver_store_is_judged() {
    let store = Store::new("judged");
    let store = store.store();
    assert!(store.on_disk(&own(ICD)).is_some());
    // Windows compares paths without regard to case.
    assert!(
        store
            .on_disk(&own(ICD).replace(STORE, &STORE.to_lowercase()))
            .is_some()
    );
    let in_store = |below: &str| format!(r"{STORE}\{below}");
    for path in [
        String::new(),
        "atig6pxx.dll".to_string(),
        r"%SystemRoot%\System32\DriverStore\FileRepository\x\atig6pxx.dll".to_string(),
        r"C:\Program Files\AMD\atig6pxx.dll".to_string(),
        r"C:\WINDOWS\System32\HostDriverStore\FileRepository\x\atig6pxx.dll".to_string(),
        STORE.to_string(),
        in_store("atig6pxx.dll"),
        in_store(r"x\\atig6pxx.dll"),
        in_store(r"x\..\..\atig6pxx.dll"),
        in_store(r"x\B026373 \atig6pxx.dll"),
        in_store(r"x/B026373\atig6pxx.dll"),
        in_store(r"x\atig6pxx.dll:stream"),
        // Two strings, and what `reg query` could not print.
        format!(r"{}\0{}", own(ICD), own(ICD_WOW)),
        own(r"0409\atig6pxx.dll"),
        in_store(r"x\B0?6373\atig6pxx.dll"),
        in_store(r"x\Treiber\atig6pxx.dll").replace("Treiber", "Tréiber"),
    ] {
        assert_eq!(store.on_disk(&path), None, "{path}");
    }
}

#[test]
fn driver_store_uses_system_windows_root() {
    let store = DriverStore::of_this_windows();
    let expected = crate::utils::cmd::windows_root().join(r"System32\DriverStore\FileRepository");
    assert_eq!(store.on_disk, expected);
    assert_eq!(store.registered, expected.to_string_lossy());
    assert!(!store.registered.contains(r"\\"));
}

#[tokio::test]
async fn the_captured_card_is_in_order() {
    let store = Store::new("captured");
    assert_eq!(found(&[], &store, true).await, None);
}

/// The state the check was written for: both entries pointed into AMD's
/// OpenGL package, the drivers beside the Direct3D driver.
#[tokio::test]
async fn entries_pointed_into_another_package_are_found_with_the_files_to_point_at() {
    let store = Store::new("found");
    let issue = found(&[ICD, ICD_WOW], &store, true).await.unwrap();

    assert_eq!(
        issue.id,
        "dev_opengl_pci_ven_1002_dev_747e_subsys_24141458_rev_ff_6_3af519_0_00000009"
    );
    assert_eq!(
        issue.title,
        "Windows cannot find the OpenGL driver of 'AMD Radeon RX 7700 XT'"
    );
    assert!(
        issue.description.starts_with(
            "Games and programs that draw with OpenGL, Minecraft among them, get only"
        ),
        "{}",
        issue.description
    );
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert_eq!(issue.benefit, Some(RepairBenefit::OpenGl));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.requires_reboot && !issue.is_selected && !issue.advice_only);
    for expected in [
        "Driver: Advanced Micro Devices, Inc. 32.0.31041.1004 (oem2.inf)".to_string(),
        format!(
            "OpenGLDriverName (REG_MULTI_SZ): {} - does not exist\n  Beside its Direct3D driver: {}",
            in_opengl_package(ICD),
            own(ICD)
        ),
        format!(
            "OpenGLDriverNameWow (REG_MULTI_SZ): {} - does not exist\n  Beside its Direct3D driver: {}",
            in_opengl_package(ICD_WOW),
            own(ICD_WOW)
        ),
    ] {
        assert!(
            issue.technical_details.contains(&expected),
            "{}",
            issue.technical_details
        );
    }
    assert_eq!(
        issue.fix_steps,
        [
            format!("Back up OpenGLDriverName of {KEY} to the registry backups"),
            format!("Back up OpenGLDriverNameWow of {KEY} to the registry backups"),
            format!(
                "reg add \"{KEY}\" /v OpenGLDriverName /t REG_MULTI_SZ /d \"{}\" /f",
                own(ICD)
            ),
            format!(
                "reg add \"{KEY}\" /v OpenGLDriverNameWow /t REG_MULTI_SZ /d \"{}\" /f",
                own(ICD_WOW)
            ),
            "Read the entries back and check that the files are there".to_string(),
            format!("{BY_HAND}Restart Windows"),
        ]
    );

    let without_backups = found(&[ICD, ICD_WOW], &store, false).await.unwrap();
    assert!(without_backups.fix_steps[0].starts_with("reg add"));
}

#[tokio::test]
async fn only_the_entry_whose_file_is_gone_is_named() {
    let store = Store::new("one");
    let issue = found(&[ICD_WOW], &store, true).await.unwrap();
    assert!(
        issue
            .description
            .starts_with("32-bit games and programs that draw with OpenGL get only"),
        "{}",
        issue.description
    );
    assert!(
        issue
            .technical_details
            .contains("OpenGLDriverNameWow (REG_MULTI_SZ)")
    );
    assert!(
        !issue
            .technical_details
            .contains("OpenGLDriverName (REG_MULTI_SZ)")
    );
    assert_eq!(issue.fix_steps.len(), 4, "{:?}", issue.fix_steps);
}

#[tokio::test]
async fn without_the_file_beside_the_direct3d_driver_it_is_advice() {
    let folder = own(ICD).rsplit_once('\\').unwrap().0.to_string();
    for (gone, why) in [
        (
            ICD,
            format!("The folder of its Direct3D driver has no {ICD} either: {folder}"),
        ),
        (
            "atidx9loader64.dll",
            "Its Direct3D driver (UserModeDriverName) is not a file in the driver store, so there is no folder to look in".to_string(),
        ),
    ] {
        let store = Store::new("advice");
        store.remove_own(gone);
        let issue = found(&[ICD, ICD_WOW], &store, true).await.unwrap();
        assert!(issue.advice_only && !issue.is_selected);
        assert_eq!(
            issue.recommended_fix,
            "Install the graphics driver from Advanced Micro Devices, Inc. again"
        );
        assert!(
            issue.technical_details.contains(&format!(
                "OpenGLDriverName (REG_MULTI_SZ): {} - does not exist\n  {why}",
                in_opengl_package(ICD)
            )),
            "{}",
            issue.technical_details
        );
    }
}

#[tokio::test]
async fn an_entry_that_is_not_judged_raises_nothing() {
    let store = Store::new("unjudged");
    let mem = InMemoryRegistryStore::new();
    mem.load_reg_query(
        &key_query(&[]).replace(&own(ICD), "atig6pxx.dll"),
        RegView::Default,
    );
    store.remove_own(ICD);
    assert_eq!(
        finding(
            &reg_for(&mem, None),
            &store.store(),
            &card(),
            "devices",
            true
        )
        .await
        .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_key_that_cannot_be_read_is_an_error() {
    let store = Store::new("unread");
    let refused = InMemoryRegistryStore::new();
    refused.fail_reads_matching(KEY, "FEHLER: Zugriff verweigert");
    for mem in [refused, InMemoryRegistryStore::new()] {
        assert!(
            finding(
                &reg_for(&mem, None),
                &store.store(),
                &card(),
                "devices",
                true
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn the_entries_are_backed_up_pointed_back_and_read_back() {
    let store = Store::new("repair");
    let mock = repairable(&[]);
    let mem = store_for(&[ICD, ICD_WOW]);
    let bdir = store.backups();
    let done = repair(
        &mock,
        &reg_for(&mem, Some(&bdir)),
        &store.store(),
        &issue_id(&card()),
        Some(&bdir),
    )
    .await
    .unwrap();
    assert!(
        done.contains(&format!("OpenGLDriverName {}", own(ICD))),
        "{done}"
    );
    assert!(done.contains("Restart Windows") && done.contains("registry backups"));

    let writes = mem.recorded_writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].value.as_deref(), Some("OpenGLDriverName"));
    assert_eq!(writes[1].value.as_deref(), Some("OpenGLDriverNameWow"));
    assert_eq!(mem.recorded_exports().len(), 2);

    // Each backup holds the entry as it was, written as reg export wrote it.
    let backups = RegBackupManager::with_dir(bdir).list_backups();
    assert_eq!(backups.len(), 2);
    let held: Vec<String> = backups
        .iter()
        .map(|record| text_of(&std::fs::read(&record.file_path).unwrap()))
        .collect();
    for (name, value) in [(ICD, "OpenGLDriverName"), (ICD_WOW, "OpenGLDriverNameWow")] {
        let lines = hex7_lines(&format!("\"{value}\"=hex(7):"), &in_opengl_package(name))
            .replace("\\\r\n  ", "");
        assert_eq!(held.iter().filter(|text| text.contains(&lines)).count(), 1);
    }
    assert!(backups.iter().all(|record| record.key_path == KEY));
}

#[tokio::test]
async fn without_backups_the_entries_are_set_straight_away() {
    let store = Store::new("no_backup");
    let mock = repairable(&[]);
    let mem = store_for(&[ICD, ICD_WOW]);
    let done = repair(
        &mock,
        &reg_for(&mem, None),
        &store.store(),
        &issue_id(&card()),
        None,
    )
    .await
    .unwrap();
    assert!(!done.contains("backup"), "{done}");
    assert!(mem.recorded_exports().is_empty());
    assert_eq!(mem.recorded_writes().len(), 2);
}

#[tokio::test]
async fn a_failed_backup_changes_nothing() {
    let store = Store::new("backup_failed");
    let mock = repairable(&[]);
    let mem = store_for(&[ICD, ICD_WOW]);
    mem.fail_exports_matching("0000", "FEHLER: Zugriff verweigert");
    let bdir = store.backups();
    let error = repair(
        &mock,
        &reg_for(&mem, Some(&bdir)),
        &store.store(),
        &issue_id(&card()),
        Some(&bdir),
    )
    .await
    .unwrap_err();
    assert!(error.starts_with("Aborted") && error.ends_with("Nothing was changed."));
    assert!(mem.recorded_writes().is_empty());
}

#[tokio::test]
async fn a_refused_entry_says_what_is_set_already() {
    let store = Store::new("refused");
    let mock = repairable(&[]);
    let mem = InMemoryRegistryStore::new();
    let base = store_for(&[ICD, ICD_WOW]);
    // Write to OpenGLDriverName succeeds, second fails via a wrapper or test store:
    // keep simple by failing after checking behavior directly via OpenGLDriverNameWow.
    let error = {
        struct FailSecond(InMemoryRegistryStore);
        #[async_trait::async_trait]
        impl RegistryStore for FailSecond {
            async fn query_key(
                &self,
                key: &str,
                view: RegView,
                recursive: bool,
            ) -> Result<Option<Vec<RegKeyValues>>, String> {
                self.0.query_key(key, view, recursive).await
            }
            async fn read_value(
                &self,
                key: &str,
                target: crate::utils::registry::ValueTarget<'_>,
                view: RegView,
            ) -> Result<Option<RegValue>, String> {
                self.0.read_value(key, target, view).await
            }
            async fn read_default_value_state(
                &self,
                key: &str,
                view: RegView,
            ) -> Result<Option<Option<RegValue>>, String> {
                self.0.read_default_value_state(key, view).await
            }
            async fn read_string_values(
                &self,
                key: &str,
                view: RegView,
            ) -> Result<Vec<RegValue>, String> {
                self.0.read_string_values(key, view).await
            }
            async fn set_value(
                &self,
                key: &str,
                target: crate::utils::registry::ValueTarget<'_>,
                data: &RegData,
                view: RegView,
            ) -> Result<(), String> {
                if matches!(
                    target,
                    crate::utils::registry::ValueTarget::Named("OpenGLDriverNameWow")
                ) {
                    return Err("FEHLER: Zugriff verweigert".to_string());
                }
                self.0.set_value(key, target, data, view).await
            }
            async fn delete_value(
                &self,
                key: &str,
                target: crate::utils::registry::ValueTarget<'_>,
                view: RegView,
            ) -> Result<bool, String> {
                self.0.delete_value(key, target, view).await
            }
            async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
                self.0.delete_key(key, view).await
            }
            async fn export_key_to_file(
                &self,
                key: &str,
                dest_file: &std::path::Path,
                view: RegView,
            ) -> Result<(), String> {
                self.0.export_key_to_file(key, dest_file, view).await
            }
            async fn find_clsid_inproc_servers(
                &self,
                dll_name: &str,
            ) -> Result<Vec<(String, String)>, String> {
                self.0.find_clsid_inproc_servers(dll_name).await
            }
        }
        let _ = mem;
        repair(
            &mock,
            &SafeRegistry::new(Arc::new(FailSecond(base))).with_auto_backup(false),
            &store.store(),
            &issue_id(&card()),
            None,
        )
        .await
        .unwrap_err()
    };
    assert!(
        error.contains(&format!("Could not set {KEY}\\OpenGLDriverNameWow")),
        "{error}"
    );
    assert!(
        error.ends_with("OpenGLDriverName is set already."),
        "{error}"
    );
}

#[tokio::test]
async fn an_entry_that_reads_back_unchanged_is_an_error() {
    let store = Store::new("unchanged");
    let mock = pc(&[ICD, ICD_WOW]);
    let mem = store_for(&[ICD, ICD_WOW]);
    mem.make_write_sticky(KEY, Some("OpenGLDriverName"), RegView::Default);
    let error = repair(
        &mock,
        &reg_for(&mem, None),
        &store.store(),
        &issue_id(&card()),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("OpenGLDriverName")
            && error.contains(&own(ICD))
            && error.contains(&in_opengl_package(ICD)),
        "{error}"
    );
}

#[tokio::test]
async fn what_is_in_order_by_now_is_left_alone() {
    let store = Store::new("in_order");
    let id = issue_id(&card());
    let healthy = pc(&[]);
    let gone = pc(&[ICD, ICD_WOW]);
    gone.set_devices(Vec::new());
    let bdir = store.backups();
    for (mock, missing) in [(healthy, &[][..]), (gone, &[ICD, ICD_WOW][..])] {
        let mem = store_for(missing);
        let res = repair_status(
            &mock,
            &reg_for(&mem, Some(&bdir)),
            &store.store(),
            &id,
            Some(&bdir),
        )
        .await
        .unwrap();
        assert!(
            matches!(&res, Repaired::NothingToRemove(why) if why.contains("nothing was changed")),
            "{res:?}"
        );
        assert!(mem.recorded_writes().is_empty());
        assert!(mem.recorded_exports().is_empty());
    }
}

#[tokio::test]
async fn without_the_file_beside_the_direct3d_driver_nothing_is_changed() {
    let store = Store::new("no_replacement");
    store.remove_own(ICD);
    let mock = repairable(&[]);
    let mem = store_for(&[ICD, ICD_WOW]);
    let bdir = store.backups();
    let error = repair(
        &mock,
        &reg_for(&mem, Some(&bdir)),
        &store.store(),
        &issue_id(&card()),
        Some(&bdir),
    )
    .await
    .unwrap_err();
    assert!(
        error.ends_with(
            "Install the graphics driver from Advanced Micro Devices, Inc. again. Nothing was changed."
        ),
        "{error}"
    );
    assert!(mem.recorded_writes().is_empty());
    assert!(mem.recorded_exports().is_empty());
}
