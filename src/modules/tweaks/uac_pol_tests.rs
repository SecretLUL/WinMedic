use super::*;
use crate::engine::issue::RepairPhase;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::registry::{InMemoryRegistryStore, RegData, RegView};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashMap;
use std::sync::Mutex;

const AV_FIXTURE: &str = include_str!("../../../tests/fixtures/console/powershell_av_products.bin");

fn uac_s(v: Option<u32>) -> InMemoryRegistryStore {
    let s = InMemoryRegistryStore::new();
    if let Some(x) = v {
        s.insert_dword_view(UAC_POLICY_KEY, ENABLE_LUA_VALUE, x, RegView::Wow64_64);
    }
    s
}

struct MockFs {
    err: Mutex<HashMap<PathBuf, String>>,
    rec: Mutex<HashMap<PathBuf, Vec<u8>>>,
}
impl PolicyFs for MockFs {
    fn read_pol(&self, p: &Path) -> Result<PolFileRead, String> {
        if let Some(e) = self.err.lock().unwrap().get(p) {
            return Err(e.clone());
        }
        StdPolicyFs.read_pol(p)
    }
    fn read_all(&self, p: &Path) -> Result<Vec<u8>, String> {
        StdPolicyFs.read_all(p)
    }
    fn remove_file(&self, p: &Path) -> Result<(), String> {
        StdPolicyFs.remove_file(p)?;
        if let Some(b) = self.rec.lock().unwrap().remove(p) {
            std::fs::write(p, b).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
struct Probe(HashMap<String, PathProbe>);
impl PathExistence for Probe {
    fn probe(&self, p: &Path) -> PathProbe {
        self.0
            .get(&p.to_string_lossy().to_ascii_lowercase())
            .copied()
            .unwrap_or(PathProbe::Missing)
    }
}
fn paths_in(d: &TempDir) -> UacPolPaths {
    UacPolPaths::new(
        d.join(r"Windows\System32\GroupPolicy\Machine\Registry.pol"),
        d.join(r"Windows\System32\GroupPolicy\User\Registry.pol"),
        d.create_dir("backups"),
        d.create_dir("Windows"),
    )
}

#[tokio::test]
async fn uac_pol_and_orphaned_av_contracts() {
    let d = TempDir::new("uac_all");
    let mut p = paths_in(&d);
    let m = MockCommandRunner::new();
    m.add_response("gpupdate.exe /force", CmdOutput::ok(""));
    let cfg = ModuleConfig::default();

    assert!(
        scan(
            &m,
            &cfg,
            &p,
            &|_| DRIVE_FIXED,
            &UacPolSeams::inert(),
            &Unchecked::default()
        )
        .await
        .is_empty()
            && m.executed().is_empty()
    );
    let fail = InMemoryRegistryStore::new();
    fail.fail_reads_matching("policies\\system", "denied");
    for (s, flag, note) in [
        (uac_s(Some(0)), true, false),
        (uac_s(Some(1)), false, false),
        (fail, false, true),
    ] {
        let nc = Unchecked::default();
        let seams = UacPolSeams {
            uac_registry: Some(Arc::new(s)),
            ..UacPolSeams::inert()
        };
        let i = scan(&m, &cfg, &p, &|_| DRIVE_FIXED, &seams, &nc).await;
        assert!(!i.is_empty() == flag && !nc.notes().is_empty() == note);
        if flag {
            assert_eq!(
                (i[0].requires_reboot, i[0].is_selected, i[0].repair_phase),
                (true, false, Some(RepairPhase::PoliciesAndServices))
            );
        }
    }
    let reg = uac_s(Some(0));
    let seams = UacPolSeams {
        uac_registry: Some(Arc::new(reg.clone())),
        ..UacPolSeams::inert()
    };
    fix(UAC_DISABLED_ID, &m, &cfg, &p, &seams).await.unwrap();
    assert_eq!(
        (
            reg.get_value_sync(UAC_POLICY_KEY, ENABLE_LUA_VALUE, RegView::Wow64_64),
            RegBackupManager::with_dir(p.backup_dir.clone())
                .list_backups()
                .len(),
        ),
        (Some(RegData::Dword(1)), 1)
    );
    let sticky = uac_s(Some(0));
    sticky.make_write_sticky(UAC_POLICY_KEY, Some(ENABLE_LUA_VALUE), RegView::Wow64_64);
    assert!(
        fix(
            UAC_DISABLED_ID,
            &m,
            &cfg,
            &p,
            &UacPolSeams {
                uac_registry: Some(Arc::new(sticky)),
                ..UacPolSeams::inert()
            }
        )
        .await
        .is_err()
    );

    let fs = Arc::new(MockFs {
        err: Default::default(),
        rec: Default::default(),
    });
    let fseams = UacPolSeams {
        policy_fs: Some(fs.clone()),
        ..UacPolSeams::inert()
    };
    d.write_file(
        r"Windows\System32\GroupPolicy\Machine\Registry.pol",
        PREG_HEADER,
    );
    d.write_file(r"Windows\System32\GroupPolicy\User\Registry.pol", b"");
    assert_eq!(
        scan(
            &m,
            &cfg,
            &p,
            &|_| DRIVE_FIXED,
            &fseams,
            &Unchecked::default()
        )
        .await[0]
            .id,
        POL_USER_CORRUPT_ID
    );
    d.write_file(r"Windows\System32\GroupPolicy\Machine\Registry.pol", b"BAD");
    fs.err
        .lock()
        .unwrap()
        .insert(p.user_pol.clone(), "denied".into());
    let nc = Unchecked::default();
    assert!(
        scan(&m, &cfg, &p, &|_| DRIVE_FIXED, &fseams, &nc).await[0].id == POL_MACHINE_CORRUPT_ID
            && nc.notes() == vec![POL_NOT_CHECKED.to_string()]
    );
    fs.err.lock().unwrap().clear();
    fix(POL_MACHINE_CORRUPT_ID, &m, &cfg, &p, &fseams)
        .await
        .unwrap();
    assert!(!p.machine_pol.exists() && m.executed().contains(&"gpupdate.exe /force".to_string()));
    fs.rec
        .lock()
        .unwrap()
        .insert(p.user_pol.clone(), b"STILL_BAD".to_vec());
    assert!(
        fix(POL_USER_CORRUPT_ID, &m, &cfg, &p, &fseams)
            .await
            .is_err()
    );

    let AvQueryResult::Products(fix_av) = parse_av_products_json(AV_FIXTURE).unwrap() else {
        panic!("expected Products")
    };
    assert!(fix_av.len() == 1 && is_builtin_defender(&fix_av[0]));
    p.windows_root = PathBuf::from(r"C:\Windows");
    let json = r#"{"ok":true,"namespace_missing":false,"products":[{"display_name":"Net","instance_guid":"{2}","product_state":266240,"path_to_signed_product_exe":"Z:\\Net\\a.exe","path_to_signed_reporting_exe":""},{"display_name":"Old","instance_guid":"{7'G}","product_state":266240,"path_to_signed_product_exe":"\"C:\\Program Files\\Old\\a.exe\"","path_to_signed_reporting_exe":""}]}"#;
    let am = MockCommandRunner::new();
    am.add_response("AntiVirusProduct", CmdOutput::ok(json));
    let aseams = UacPolSeams {
        path_probe: Some(Arc::new(Probe(HashMap::from([(
            r"c:\program files\old\a.exe".into(),
            PathProbe::Missing,
        )])))),
        ..UacPolSeams::inert()
    };
    let ai = scan(
        &am,
        &cfg,
        &p,
        &|c| if c == 'Z' { 4 } else { DRIVE_FIXED },
        &aseams,
        &Unchecked::default(),
    )
    .await;
    assert!(
        ai.len() == 1
            && ai[0].id == ORPHANED_AV_ID
            && ai[0].advice_only
            && ai[0].fix_steps.iter().any(|s| s.contains("'{7''G}'"))
            && !handles_issue(ORPHANED_AV_ID)
    );
}

#[cfg(windows)]
#[test]
fn std_policy_fs_rejects_junctions() {
    use std::os::windows::process::CommandExt;
    let d = TempDir::new("uac_j");
    let v = d.create_dir("victim");
    let vp = v.join("Registry.pol");
    std::fs::write(&vp, b"BAD").unwrap();
    let pj = d.join("parent");
    let lj = d.create_dir("rp").join("Registry.pol");
    for l in [&pj, &lj] {
        assert!(
            std::process::Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(l)
                .arg(&v)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    for t in [pj.join("Registry.pol"), pj.join("Missing.pol"), lj.clone()] {
        assert!(
            StdPolicyFs.read_pol(&t).is_err()
                && StdPolicyFs.read_all(&t).is_err()
                && StdPolicyFs.remove_file(&t).is_err()
        );
    }
    assert_eq!(std::fs::read(&vp).unwrap(), b"BAD");
    let _ = std::fs::remove_dir(&lj);
    let _ = std::fs::remove_dir(&pj);
}
