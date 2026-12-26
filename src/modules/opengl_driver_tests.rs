use super::test_support::*;
use super::*;
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::reg_backup::test_support::{hex7_lines, text_of};
use crate::utils::registry::{InMemoryRegistryStore, RegView};
use std::sync::Arc;

fn store_for(missing: &[&str]) -> InMemoryRegistryStore {
    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query(&key_query(missing), RegView::Default);
    reg
}
fn reg_for(store: &InMemoryRegistryStore, bdir: Option<&std::path::Path>) -> SafeRegistry {
    let mut reg = SafeRegistry::new(Arc::new(store.clone())).with_auto_backup(bdir.is_some());
    if let Some(dir) = bdir {
        reg = reg.with_backup_dir(dir.to_path_buf());
    }
    reg
}
async fn found(missing: &[&str], store: &Store, backup: bool) -> Option<Issue> {
    let mem = store_for(missing);
    let bdir = backup.then(|| store.backups());
    finding(
        &reg_for(&mem, bdir.as_deref()),
        &store.store(),
        &card(),
        "devices",
        backup,
    )
    .await
    .unwrap()
}

#[test]
fn filters_graphics_cards_and_driver_store_paths() {
    let dev = |problem, driver: &str| PnpDevice {
        problem,
        driver: driver.into(),
        ..card()
    };
    let devs = [
        card(),
        dev(43, r"{4d36e968-e325-11ce-bfc1-08002be10318}\0002"),
        dev(0, r"{4d36e972-e325-11ce-bfc1-08002be10318}\0003"),
        dev(0, ""),
    ];
    let checked: Vec<&str> = graphics_cards(&devs).map(|c| c.driver.as_str()).collect();
    assert_eq!(checked, [r"{4d36e968-e325-11ce-bfc1-08002be10318}\0000"]);

    let store = Store::new("judged").store();
    assert!(store.on_disk(&own(ICD)).is_some());
    for bad in [
        "atig6pxx.dll",
        r"C:\Program Files\AMD\atig6pxx.dll",
        &format!(r"{STORE}\x\..\..\atig6pxx.dll"),
        &format!(r"{STORE}\x\atig6pxx.dll:stream"),
        &format!(r"{}\0{}", own(ICD), own(ICD_WOW)),
    ] {
        assert_eq!(store.on_disk(bad), None, "{bad}");
    }
}

#[tokio::test]
async fn finding_detects_missing_icd_and_advice_fallback() {
    let store = Store::new("found");
    assert_eq!(found(&[], &store, true).await, None);

    let issue = found(&[ICD, ICD_WOW], &store, true).await.unwrap();
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::High);
    assert!(issue.requires_reboot && !issue.is_selected && !issue.advice_only);
    assert!(issue.fix_steps[0].starts_with("Back up OpenGLDriverName"));

    // Unreadable/missing key fails; missing replacement beside Direct3D driver is advice-only.
    let refused = InMemoryRegistryStore::new();
    refused.fail_reads_matching(KEY, "FEHLER: Zugriff verweigert");
    assert!(
        finding(
            &reg_for(&refused, None),
            &store.store(),
            &card(),
            "devices",
            true
        )
        .await
        .is_err()
    );

    let nr = Store::new("no_rep");
    nr.remove_own(ICD);
    assert!(found(&[ICD, ICD_WOW], &nr, true).await.unwrap().advice_only);
    let mem_nr = store_for(&[ICD, ICD_WOW]);
    let bdir = nr.backups();
    assert!(
        repair(
            &repairable(&[]),
            &reg_for(&mem_nr, Some(&bdir)),
            &nr.store(),
            &issue_id(&card()),
            Some(&bdir)
        )
        .await
        .is_err()
    );
    assert!(mem_nr.recorded_writes().is_empty() && mem_nr.recorded_exports().is_empty());
}

#[tokio::test]
async fn repair_backups_writes_readback_and_noop_gates() {
    let store = Store::new("repair");
    let mem = store_for(&[ICD, ICD_WOW]);
    let bdir = store.backups();
    let done = repair(
        &repairable(&[]),
        &reg_for(&mem, Some(&bdir)),
        &store.store(),
        &issue_id(&card()),
        Some(&bdir),
    )
    .await
    .unwrap();
    assert!(done.contains(&format!("OpenGLDriverName {}", own(ICD))));
    assert_eq!(
        (mem.recorded_writes().len(), mem.recorded_exports().len()),
        (2, 2)
    );

    let backups = RegBackupManager::with_dir(bdir).list_backups();
    assert_eq!(backups.len(), 2);
    let held: Vec<String> = backups
        .iter()
        .map(|r| text_of(&std::fs::read(&r.file_path).unwrap()))
        .collect();
    for (name, value) in [(ICD, "OpenGLDriverName"), (ICD_WOW, "OpenGLDriverNameWow")] {
        let lines = hex7_lines(&format!("\"{value}\"=hex(7):"), &in_opengl_package(name))
            .replace("\\\r\n  ", "");
        assert_eq!(held.iter().filter(|t| t.contains(&lines)).count(), 1);
    }

    // Failed backup aborts with zero writes; sticky write fails read-back.
    let bf = store_for(&[ICD, ICD_WOW]);
    bf.fail_exports_matching("0000", "denied");
    let bdir_f = store.backups();
    assert!(
        repair(
            &repairable(&[]),
            &reg_for(&bf, Some(&bdir_f)),
            &store.store(),
            &issue_id(&card()),
            Some(&bdir_f)
        )
        .await
        .is_err()
    );
    assert!(bf.recorded_writes().is_empty());

    let st = store_for(&[ICD, ICD_WOW]);
    st.make_write_sticky(KEY, Some("OpenGLDriverName"), RegView::Default);
    assert!(
        repair(
            &pc(&[ICD, ICD_WOW]),
            &reg_for(&st, None),
            &store.store(),
            &issue_id(&card()),
            None
        )
        .await
        .is_err()
    );

    let healthy = store_for(&[]);
    let res = repair_status(
        &pc(&[]),
        &reg_for(&healthy, Some(&bdir_f)),
        &store.store(),
        &issue_id(&card()),
        Some(&bdir_f),
    )
    .await
    .unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)) && healthy.recorded_writes().is_empty());
}
