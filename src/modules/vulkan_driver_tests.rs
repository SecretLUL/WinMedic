use super::*;
use crate::modules::opengl_driver::test_support as ogl;
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::reg_backup::test_support::text_of;
use crate::utils::cmd::MockCommandRunner;
use crate::utils::registry::{InMemoryRegistryStore, RegData};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashSet;

const AMD64: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\amdvlk.inf_amd64_914ba89eaaafdf60\amd-vulkan64.json";
const AMD32: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\amdvlk.inf_amd64_914ba89eaaafdf60\amd-vulkan32.json";
const NV64: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_deadbeef01234567\nv-vk64.json";
const NV32: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_deadbeef01234567\nv-vk32.json";
const UNI: [&str; 3] = [
    r"C:\Users\Łukasz\Drivers\vk_pl.json",
    r"C:\Драйверы\Вулкан\vk_ru.json",
    r"C:\ドライバ\火山\vk_jp.json",
];

fn reg_f(s: &InMemoryRegistryStore, d: Option<&Path>) -> SafeRegistry {
    let mut r = SafeRegistry::new(Arc::new(s.clone())).with_auto_backup(d.is_some());
    if let Some(p) = d {
        r = r.with_backup_dir(p.to_path_buf());
    }
    r
}
struct TempFs {
    root: PathBuf,
    blocked: HashSet<String>,
}
impl TempFs {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            blocked: HashSet::new(),
        }
    }
    fn map(&self, p: &Path) -> PathBuf {
        let r = p.to_string_lossy().replace('/', "\\");
        let s = r.strip_prefix(r"\\?\").unwrap_or(&r);
        let b = s.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\" {
            let d = char::from(b[0]).to_ascii_uppercase();
            s[3..]
                .split('\\')
                .filter(|x| !x.is_empty())
                .fold(self.root.join(format!("drive_{d}")), |a, x| a.join(x))
        } else {
            self.root.join("other").join(s.replace('\\', "_"))
        }
    }
    fn write(&self, vp: &str, c: &str) {
        let real = self.map(Path::new(vp));
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::write(real, c).unwrap();
    }
}
impl VulkanFs for TempFs {
    fn check_file(&self, p: &Path) -> FileCheck {
        if self
            .blocked
            .contains(&canonical_compare_path(&p.to_string_lossy()))
        {
            return FileCheck::Inaccessible;
        }
        match self.map(p).try_exists() {
            Ok(true) => FileCheck::Present,
            Ok(false) => FileCheck::Missing,
            Err(_) => FileCheck::Inaccessible,
        }
    }
    fn read_to_string(&self, p: &Path) -> Result<String, String> {
        std::fs::read_to_string(self.map(p)).map_err(|e| e.to_string())
    }
}
fn env_of(fs: TempFs) -> VulkanEnv {
    let dt: DriveTypeSource = Arc::new(|c| match c {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    });
    VulkanEnv::custom(dt, PathBuf::from(r"C:\Windows"), Arc::new(fs))
}
fn orphan(k: &str, n: &str, v: RegView) -> (MockCommandRunner, InMemoryRegistryStore) {
    let m = MockCommandRunner::new();
    m.set_devices(vec![ogl::card()]);
    let r = InMemoryRegistryStore::new();
    r.load_reg_query(&ogl::key_query(&[]), RegView::Default);
    r.insert_dword_view(k, n, 0, v);
    (m, r)
}

#[test]
fn icd_paths_and_wow64() {
    let h = registry::expand_hive(VULKAN_DRIVERS_KEY_X64);
    let q = format!(
        "\r\n{h}\r\n    {AMD64}    REG_DWORD    0x0\r\n    {NV64}    REG_DWORD    0x1\r\n\r\n"
    );
    assert_eq!(
        active_icd_paths(&registry::parse_reg_query(&q)[0].values),
        [AMD64]
    );

    let tmp = TempDir::new("vk_p");
    let mut fs = TempFs::new(tmp.path().to_path_buf());
    let ds = r"C:\Windows\System32\DriverStore\FileRepository\g\vk32.json";
    fs.write(
        r"C:\D\A\vk.json",
        r#"{"ICD":{"library_path":".\\a64.dll"}}"#,
    );
    fs.write(r"C:\D\A\a64.dll", "d");
    fs.write(
        r"C:\Windows\SysWOW64\nv32.json",
        r#"{"ICD":{"library_path":".\\nv32.dll"}}"#,
    );
    fs.write(r"C:\Windows\SysWOW64\nv32.dll", "d");
    fs.write(ds, r#"{"ICD":{"library_path":".\\v.dll"}}"#);
    fs.write(
        r"C:\Windows\System32\DriverStore\FileRepository\g\v.dll",
        "d",
    );
    fs.blocked
        .insert(canonical_compare_path(r"C:\Locked\icd.json"));
    let env = env_of(fs);
    for (arch, path, bad) in [
        (VulkanArch::X64, r"C:\D\A\vk.json", false),
        (VulkanArch::X64, r"C:\D\Miss\vk.json", true),
        (VulkanArch::X64, r"\\srv\s\icd.json", false),
        (VulkanArch::X64, r"C:\Locked\icd.json", false),
        (VulkanArch::X86, r"C:\Windows\System32\nv32.json", false),
        (VulkanArch::X86, ds, false),
    ] {
        assert_eq!(check_icd_entry(&env, arch, path).is_some(), bad, "{path}");
    }
}

#[tokio::test]
async fn scan_and_repair_guardrails() {
    let tmp = TempDir::new("vk_sr");
    let bak = tmp.path().join("bak");
    let fs = TempFs::new(tmp.path().join("fs"));
    fs.write(AMD64, r#"{"ICD":{"library_path":".\\amdvlk64.dll"}}"#);
    let env = env_of(fs);

    let r = InMemoryRegistryStore::new();
    r.load_reg_query(&ogl::key_query(&[]), RegView::Default);
    r.insert_dword_view(VULKAN_DRIVERS_KEY_X64, AMD64, 0, RegView::Wow64_64);
    r.insert_dword_view(VULKAN_DRIVERS_KEY_X64, NV64, 0, RegView::Wow64_64);
    r.insert_dword_view(VULKAN_DRIVERS_KEY_X86, AMD32, 0, RegView::Wow64_32);
    r.insert_dword_view(VULKAN_DRIVERS_KEY_X86, NV32, 0, RegView::Wow64_32);
    let issues = findings(&reg_f(&r, None), &env, &[ogl::card()], "devices", true)
        .await
        .unwrap();
    assert!(
        issues.len() == 3
            && issues
                .iter()
                .any(|i| i.id.starts_with(ACTIVE_ID_PREFIX) && i.advice_only)
    );

    let dv = InMemoryRegistryStore::new();
    dv.fail_reads_matching(r"Khronos\Vulkan", "d");
    assert!(
        findings(&reg_f(&dv, None), &env, &[], "devices", true)
            .await
            .is_err()
    );

    let id64 = orphan_issue_id(VulkanArch::X64, NV64);
    let (m, reg) = orphan(VULKAN_DRIVERS_KEY_X64, NV64, RegView::Wow64_64);
    let rs = repair_status(&m, &reg_f(&reg, Some(&bak)), &env, &id64, Some(&bak)).await;
    assert!(matches!(rs.unwrap(), Repaired::Changed(_)));
    let recs = RegBackupManager::with_dir(bak).list_backups();
    assert!(
        recs.len() == 1
            && text_of(&std::fs::read(&recs[0].file_path).unwrap()).contains("=dword:00000000")
    );

    let (fm, fr) = orphan(VULKAN_DRIVERS_KEY_X86, NV32, RegView::Wow64_32);
    let bad = tmp.path().join("bad_bak");
    std::fs::write(&bad, b"x").unwrap();
    let id32 = orphan_issue_id(VulkanArch::X86, NV32);
    assert!(
        repair(&fm, &reg_f(&fr, Some(&bad)), &env, &id32, Some(&bad))
            .await
            .is_err()
    );
    assert!(fr.recorded_deletes().is_empty());

    let (am, ar) = orphan(VULKAN_DRIVERS_KEY_X64, AMD64, RegView::Wow64_64);
    let aid = orphan_issue_id(VulkanArch::X64, AMD64);
    assert!(
        repair(&am, &reg_f(&ar, None), &env, &aid, None)
            .await
            .is_err()
    );
    assert!(ar.recorded_deletes().is_empty());
}

#[cfg(windows)]
#[test]
fn winreg_unicode_temp_hive() {
    let dir = TempDir::new("vk_u16");
    let root = winreg::RegKey::load_app_key(dir.join("t.dat"), false).unwrap();
    let (k, _) = root.create_subkey(r"Khronos\Vulkan\Drivers").unwrap();
    for p in UNI {
        k.set_value(p, &0u32).unwrap();
    }
    let act = active_icd_paths(&registry::read_all_values_from_regkey(&k));
    for p in UNI {
        assert!(act.iter().any(|x| x == p));
        k.delete_value(p).unwrap();
        assert!(registry::read_value_from_regkey(&k, p).unwrap().is_none());
    }
}

#[tokio::test]
async fn repair_utf16_no_reg_exe_fallback() {
    let tmp = TempDir::new("vk_ur");
    for p in UNI {
        let id = orphan_issue_id(VulkanArch::X64, p);
        let st = Arc::new(InMemoryRegistryStore::new());
        st.insert_dword(VULKAN_DRIVERS_KEY_X64, p, 0);
        st.make_delete_sticky(VULKAN_DRIVERS_KEY_X64, Some(p), RegView::Default);
        let env = env_of(TempFs::new(tmp.path().to_path_buf())).with_registry(st.clone());
        let m = MockCommandRunner::new();
        m.set_devices(vec![ogl::card()]);
        ogl::answer_for_the_key(&m, &[]);
        assert!(
            repair_status(&m, &reg_f(&st, None), &env, &id, None)
                .await
                .is_err()
        );
        assert!(
            !m.executed()
                .iter()
                .any(|c| c.starts_with(&format!("reg.exe query {VULKAN_DRIVERS_KEY_X64}")))
        );

        let ok = Arc::new(InMemoryRegistryStore::new());
        ok.insert_dword(VULKAN_DRIVERS_KEY_X64, p, 0);
        let env2 = env_of(TempFs::new(tmp.path().to_path_buf())).with_registry(ok.clone());
        assert!(matches!(
            repair_status(&m, &reg_f(&ok, None), &env2, &id, None)
                .await
                .unwrap(),
            Repaired::Changed(_)
        ));
        assert_eq!(
            ok.get_value_sync(VULKAN_DRIVERS_KEY_X64, p, RegView::Default),
            None
        );
        assert_eq!(
            st.get_value_sync(VULKAN_DRIVERS_KEY_X64, p, RegView::Default),
            Some(RegData::Dword(0))
        );
    }
}
