use super::*;
use crate::modules::opengl_driver::test_support as ogl;
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::reg_backup::test_support::text_of;
use crate::utils::cmd::MockCommandRunner;
use crate::utils::registry::{InMemoryRegistryStore, RegData};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashSet;

fn reg_for(store: &InMemoryRegistryStore, backup_dir: Option<&Path>) -> SafeRegistry {
    let mut reg = SafeRegistry::new(Arc::new(store.clone())).with_auto_backup(backup_dir.is_some());
    if let Some(dir) = backup_dir {
        reg = reg.with_backup_dir(dir.to_path_buf());
    }
    reg
}

const AMD_VK64: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\amdvlk.inf_amd64_914ba89eaaafdf60\amd-vulkan64.json";
const AMD_VK32: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\amdvlk.inf_amd64_914ba89eaaafdf60\amd-vulkan32.json";
const OLD_NV_VK64: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_deadbeef01234567\nv-vk64.json";
const OLD_NV_VK32: &str = r"C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64_deadbeef01234567\nv-vk32.json";

/// TempDir-backed [`VulkanFs`] mapping Windows drive paths (`C:\...`) under a
/// private temp folder, plus an optional set of simulated inaccessible paths
/// (e.g. locked BitLocker volumes). Zero host filesystem touches.
struct TempVulkanFs {
    root: PathBuf,
    inaccessible: HashSet<String>,
}

impl TempVulkanFs {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            inaccessible: HashSet::new(),
        }
    }

    fn map(&self, path: &Path) -> PathBuf {
        let raw = path.to_string_lossy().replace('/', "\\");
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let bytes = stripped.as_bytes();
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\" {
            let drive = char::from(bytes[0]).to_ascii_uppercase();
            let mut out = self.root.join(format!("drive_{drive}"));
            for part in stripped[3..].split('\\').filter(|p| !p.is_empty()) {
                out.push(part);
            }
            out
        } else {
            self.root.join("other").join(stripped.replace('\\', "_"))
        }
    }

    fn write(&self, virtual_path: &str, contents: &str) {
        let real = self.map(Path::new(virtual_path));
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::write(real, contents).unwrap();
    }

    fn mark_inaccessible(&mut self, virtual_path: &str) {
        self.inaccessible
            .insert(canonical_compare_path(virtual_path));
    }
}

impl VulkanFs for TempVulkanFs {
    fn check_file(&self, path: &Path) -> FileCheck {
        if self
            .inaccessible
            .contains(&canonical_compare_path(&path.to_string_lossy()))
        {
            return FileCheck::Inaccessible;
        }
        let real = self.map(path);
        match real.try_exists() {
            Ok(true) => FileCheck::Present,
            Ok(false) => FileCheck::Missing,
            Err(_) => FileCheck::Inaccessible,
        }
    }

    fn read_to_string(&self, path: &Path) -> Result<String, String> {
        if self
            .inaccessible
            .contains(&canonical_compare_path(&path.to_string_lossy()))
        {
            return Err("Access is denied".to_string());
        }
        let real = self.map(path);
        std::fs::read_to_string(real).map_err(|e| e.to_string())
    }
}

fn fixed_c_only() -> DriveTypeSource {
    Arc::new(|letter| match letter {
        'C' => DRIVE_FIXED,
        'E' => 2, // DRIVE_REMOVABLE
        'Z' => 4, // DRIVE_REMOTE (mapped network drive)
        _ => 1,   // DRIVE_NO_ROOT_DIR
    })
}

fn reg_query_vulkan(key: &str, entries: &[(&str, &str, &str)]) -> String {
    let mut out = format!("\r\n{}\r\n", registry::expand_hive(key));
    for (name, kind, data) in entries {
        out.push_str(&format!("    {name}    {kind}    {data}\r\n"));
    }
    out.push_str("\r\n");
    out
}

fn make_env(fs: TempVulkanFs) -> VulkanEnv {
    VulkanEnv::custom(fixed_c_only(), PathBuf::from(r"C:\Windows"), Arc::new(fs))
}

#[test]
fn active_icd_paths_selects_only_dword_zero_entries() {
    let parsed = registry::parse_reg_query(&reg_query_vulkan(
        VULKAN_DRIVERS_KEY_X64,
        &[
            (AMD_VK64, "REG_DWORD", "0x0"),
            (OLD_NV_VK64, "REG_DWORD", "0x1"),
            (r"C:\Other\disabled2.json", "REG_DWORD", "0x2"),
            (r"C:\Other\wrong_type.json", "REG_SZ", "0"),
            ("(Default)", "REG_DWORD", "0x0"),
        ],
    ));
    let active = active_icd_paths(&parsed[0].values);
    assert_eq!(active, [AMD_VK64]);
}

#[test]
fn check_icd_entry_handles_relative_absolute_bare_and_non_fixed_paths() {
    let tmp = TempDir::new("vulkan_paths");
    let mut fs = TempVulkanFs::new(tmp.path().to_path_buf());

    // 1. Valid relative library_path (.\amdvlk64.dll) -> healthy
    fs.write(
        r"C:\Drivers\Amd\amd-vulkan64.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\amdvlk64.dll","api_version":"1.3.290"}}"#,
    );
    fs.write(r"C:\Drivers\Amd\amdvlk64.dll", "dll");

    // 2. Manifest exists, relative library_path missing -> LibraryMissing
    fs.write(
        r"C:\Drivers\BrokenRel\vk.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\missing_vk.dll"}}"#,
    );

    // 3. Manifest exists, absolute library_path missing -> LibraryMissing
    fs.write(
        r"C:\Drivers\BrokenAbs\vk.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\Drivers\\BrokenAbs\\gone64.dll"}}"#,
    );

    // 4. Bare filename resolved in System32 -> healthy
    fs.write(
        r"C:\Drivers\BareOk\nv-vk64.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"nvoglv64.dll"}}"#,
    );
    fs.write(r"C:\Windows\System32\nvoglv64.dll", "dll");

    // 5. Bare filename missing from both manifest dir and System32 -> LibraryMissing
    fs.write(
        r"C:\Drivers\BareGone\nv-vk64.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"old_nvoglv64.dll"}}"#,
    );

    // 6. Manifest exists, library_path points to network share -> ignored
    fs.write(
        r"C:\Drivers\NetLib\vk.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"\\\\fileserver\\gpu\\vk.dll"}}"#,
    );

    // 7. Inaccessible / locked manifest and inaccessible library -> never flagged
    fs.mark_inaccessible(r"C:\Locked\icd.json");
    fs.write(
        r"C:\Drivers\LockedLib\vk.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\Locked\\vk.dll"}}"#,
    );
    fs.mark_inaccessible(r"C:\Locked\vk.dll");

    let env = make_env(fs);

    // Healthy cases
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\Amd\amd-vulkan64.json"),
        None
    );
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\BareOk\nv-vk64.json"),
        None
    );

    // Provably missing on fixed drive
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\DoesNotExist\vk.json"),
        Some(BrokenReason::ManifestMissing)
    );
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\BrokenRel\vk.json"),
        Some(BrokenReason::LibraryMissing {
            library_path_raw: r".\missing_vk.dll".to_string(),
            resolved_path: PathBuf::from(r"C:\Drivers\BrokenRel\missing_vk.dll"),
        })
    );
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\BrokenAbs\vk.json"),
        Some(BrokenReason::LibraryMissing {
            library_path_raw: r"C:\Drivers\BrokenAbs\gone64.dll".to_string(),
            resolved_path: PathBuf::from(r"C:\Drivers\BrokenAbs\gone64.dll"),
        })
    );
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Drivers\BareGone\nv-vk64.json"),
        Some(BrokenReason::LibraryMissing {
            library_path_raw: "old_nvoglv64.dll".to_string(),
            resolved_path: PathBuf::from(r"C:\Drivers\BareGone\old_nvoglv64.dll"),
        })
    );

    // Network shares, removable drives, unmounted drives, inaccessible volumes -> NEVER flagged
    for safe_path in [
        r"\\server\share\icd.json",
        r"\\?\UNC\server\share\icd.json",
        r"E:\USB\icd.json",
        r"Z:\Mapped\icd.json",
        r"Q:\Unmounted\icd.json",
        r"C:\Locked\icd.json",
        r"C:\Drivers\NetLib\vk.json",
        r"C:\Drivers\LockedLib\vk.json",
        r"%SystemRoot%\System32\icd.json",
        r"C:\Drivers\Mangled?\icd.json",
    ] {
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X64, safe_path),
            None,
            "must never flag {safe_path}"
        );
    }
}

#[tokio::test]
async fn active_gpu_broken_vulkan_emits_advice_while_orphaned_icd_is_repairable() {
    let tmp = TempDir::new("vulkan_active_vs_orphan");
    let fs = TempVulkanFs::new(tmp.path().to_path_buf());
    // Active GPU's 64-bit manifest exists but its DLL is missing; 32-bit manifest is missing.
    fs.write(
        AMD_VK64,
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\amdvlk64.dll"}}"#,
    );
    let env = make_env(fs);

    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query(&ogl::key_query(&[]), RegView::Default);
    reg.insert_dword_view(VULKAN_DRIVERS_KEY_X64, AMD_VK64, 0, RegView::Wow64_64);
    reg.insert_dword_view(VULKAN_DRIVERS_KEY_X64, OLD_NV_VK64, 0, RegView::Wow64_64);
    reg.insert_dword_view(
        VULKAN_DRIVERS_KEY_X64,
        r"C:\Disabled\old.json",
        1,
        RegView::Wow64_64,
    );
    reg.insert_dword_view(VULKAN_DRIVERS_KEY_X86, AMD_VK32, 0, RegView::Wow64_32);
    reg.insert_dword_view(VULKAN_DRIVERS_KEY_X86, OLD_NV_VK32, 0, RegView::Wow64_32);

    let issues = findings(&reg_for(&reg, None), &env, &[ogl::card()], "devices", true)
        .await
        .unwrap();
    assert_eq!(issues.len(), 3, "{issues:?}");

    // 1. Active AMD GPU broken Vulkan -> single grouped advice-only finding
    let active = issues
        .iter()
        .find(|i| i.id.starts_with(ACTIVE_ID_PREFIX))
        .expect("active GPU advice finding");
    assert_eq!(active.id, active_gpu_issue_id(&ogl::card()));
    assert!(active.advice_only && !active.is_selected && !active.requires_reboot);
    assert_eq!(active.risk_score, RiskScore::High);
    assert!(active.title.contains("AMD Radeon RX 7700 XT"));
    assert!(
        active
            .recommended_fix
            .contains("Advanced Micro Devices, Inc.")
    );
    assert!(active.technical_details.contains(AMD_VK64));
    assert!(active.technical_details.contains(AMD_VK32));
    assert!(active.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));

    // 2. Dead orphaned 64-bit & 32-bit NVIDIA leftovers -> High risk, unticked, Phase 2
    let x64_orphan = issues
        .iter()
        .find(|i| i.id == orphan_issue_id(VulkanArch::X64, OLD_NV_VK64))
        .expect("x64 orphan");
    assert!(!x64_orphan.advice_only && !x64_orphan.is_selected && !x64_orphan.requires_reboot);
    assert_eq!(x64_orphan.risk_score, RiskScore::High);
    assert_eq!(
        x64_orphan.effective_repair_phase(),
        RepairPhase::PoliciesAndServices
    );
    assert!(x64_orphan.fix_steps[0].contains("Back up"));
    assert!(x64_orphan.fix_steps[1].contains("reg delete"));

    let x86_orphan = issues
        .iter()
        .find(|i| i.id == orphan_issue_id(VulkanArch::X86, OLD_NV_VK32))
        .expect("x86 orphan");
    assert_ne!(x64_orphan.id, x86_orphan.id);
    assert!(x86_orphan.id.starts_with("dev_vulkan_orphan_x86_"));
    assert!(!x86_orphan.is_selected);
}

#[tokio::test]
async fn active_gpu_matched_via_driver_store_package_folder_without_vulkan_driver_name() {
    let tmp = TempDir::new("vulkan_driverstore_match");
    let fs = TempVulkanFs::new(tmp.path().to_path_buf());
    let env = make_env(fs);

    // Manifest in the active AMD card's own UserModeDriverName DriverStore package
    let in_own_pkg = ogl::own("custom-vulkan64.json");
    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query(&ogl::key_query(&[]), RegView::Default);
    reg.insert_dword_view(VULKAN_DRIVERS_KEY_X64, &in_own_pkg, 0, RegView::Wow64_64);

    let issues = findings(&reg_for(&reg, None), &env, &[ogl::card()], "devices", true)
        .await
        .unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].id.starts_with(ACTIVE_ID_PREFIX));
    assert!(issues[0].advice_only);
}

#[tokio::test]
async fn missing_khronos_keys_are_healthy_but_access_denied_returns_err() {
    let tmp = TempDir::new("vulkan_reg_err");
    let env = make_env(TempVulkanFs::new(tmp.path().to_path_buf()));

    // Missing keys -> Ok(empty)
    let empty_reg = InMemoryRegistryStore::new();
    assert!(
        findings(&reg_for(&empty_reg, None), &env, &[], "devices", true)
            .await
            .unwrap()
            .is_empty()
    );

    // Access denied on Vulkan key -> Err (Unchecked)
    let denied_vk = InMemoryRegistryStore::new();
    denied_vk.fail_reads_matching(r"Khronos\Vulkan", "FEHLER: Zugriff verweigert");
    assert!(
        findings(&reg_for(&denied_vk, None), &env, &[], "devices", true)
            .await
            .is_err()
    );

    // Access denied on active GPU driver key -> Err (must never misclassify as orphaned)
    let denied_gpu = InMemoryRegistryStore::new();
    denied_gpu.insert_dword_view(VULKAN_DRIVERS_KEY_X64, AMD_VK64, 0, RegView::Wow64_64);
    denied_gpu.fail_reads_matching("0000", "ERROR: Access is denied.");
    assert!(
        findings(
            &reg_for(&denied_gpu, None),
            &env,
            &[ogl::card()],
            "devices",
            true
        )
        .await
        .is_err()
    );
}

fn repairable_orphan_store(
    key: &str,
    value_name: &str,
    view: RegView,
) -> (MockCommandRunner, InMemoryRegistryStore) {
    let mock = MockCommandRunner::new();
    mock.set_devices(vec![ogl::card()]);
    let reg = InMemoryRegistryStore::new();
    reg.load_reg_query(&ogl::key_query(&[]), RegView::Default);
    reg.insert_dword_view(key, value_name, 0, view);
    (mock, reg)
}

#[tokio::test]
async fn repair_backs_up_deletes_and_reads_back_orphaned_icd() {
    let tmp = TempDir::new("vulkan_repair_ok");
    let backups = tmp.path().join("backups");
    let env = make_env(TempVulkanFs::new(tmp.path().join("fs")));
    let (mock, reg) =
        repairable_orphan_store(VULKAN_DRIVERS_KEY_X64, OLD_NV_VK64, RegView::Wow64_64);
    let id = orphan_issue_id(VulkanArch::X64, OLD_NV_VK64);

    let res = repair_status(
        &mock,
        &reg_for(&reg, Some(&backups)),
        &env,
        &id,
        Some(&backups),
    )
    .await
    .unwrap();
    assert!(
        matches!(&res, Repaired::Changed(msg) if msg.contains("nv-vk64.json") && msg.contains("registry backups")),
        "{res:?}"
    );
    assert_eq!(reg.recorded_exports().len(), 0); // single-value DWORD backup formats directly
    assert_eq!(reg.recorded_deletes().len(), 1);
    assert_eq!(
        reg.get_value_sync(VULKAN_DRIVERS_KEY_X64, OLD_NV_VK64, RegView::Wow64_64),
        None
    );

    // Verify anchored backup contains the exact deleted DWORD value.
    let records = RegBackupManager::with_dir(backups).list_backups();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].key_path, VULKAN_DRIVERS_KEY_X64);
    let reg_text = text_of(&std::fs::read(&records[0].file_path).unwrap());
    assert!(
        reg_text.contains(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Khronos\Vulkan\Drivers]"),
        "{reg_text}"
    );
    assert!(reg_text.contains("=dword:00000000"), "{reg_text}");
}

#[tokio::test]
async fn repair_skips_backup_when_disabled_and_aborts_on_backup_failure() {
    let tmp = TempDir::new("vulkan_repair_backup_toggle");
    let env = make_env(TempVulkanFs::new(tmp.path().join("fs")));
    let id = orphan_issue_id(VulkanArch::X86, OLD_NV_VK32);

    // auto_backup_registry = false -> no backup created, deletion succeeds.
    let (mock, reg) =
        repairable_orphan_store(VULKAN_DRIVERS_KEY_X86, OLD_NV_VK32, RegView::Wow64_32);
    let msg = repair(&mock, &reg_for(&reg, None), &env, &id, None)
        .await
        .unwrap();
    assert!(!msg.contains("backups"), "{msg}");
    assert_eq!(reg.recorded_deletes().len(), 1);

    // Backup fails (directory path is a regular file) -> abort before delete.
    let (fail_mock, fail_reg) =
        repairable_orphan_store(VULKAN_DRIVERS_KEY_X86, OLD_NV_VK32, RegView::Wow64_32);
    let bad_backups = tmp.path().join("bad_backup_file");
    std::fs::write(&bad_backups, b"blocker").unwrap();
    let err = repair(
        &fail_mock,
        &reg_for(&fail_reg, Some(&bad_backups)),
        &env,
        &id,
        Some(&bad_backups),
    )
    .await
    .unwrap_err();
    assert!(
        err.starts_with("Aborted:") && err.ends_with("Nothing was changed."),
        "{err}"
    );
    assert!(fail_reg.recorded_deletes().is_empty());
}

#[tokio::test]
async fn repair_fails_honestly_if_value_remains_after_delete_or_belongs_to_active_gpu() {
    let tmp = TempDir::new("vulkan_repair_guardrails");
    let env = make_env(TempVulkanFs::new(tmp.path().join("fs")));

    // 1. Value still reads back after delete -> Err
    let (stuck_mock, stuck_reg) =
        repairable_orphan_store(VULKAN_DRIVERS_KEY_X64, OLD_NV_VK64, RegView::Wow64_64);
    stuck_reg.make_delete_sticky(VULKAN_DRIVERS_KEY_X64, Some(OLD_NV_VK64), RegView::Wow64_64);
    let err = repair(
        &stuck_mock,
        &reg_for(&stuck_reg, None),
        &env,
        &orphan_issue_id(VulkanArch::X64, OLD_NV_VK64),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.contains("still present"), "{err}");

    // 2. Entry actually belongs to active AMD GPU -> refuse to delete
    let (active_mock, active_reg) =
        repairable_orphan_store(VULKAN_DRIVERS_KEY_X64, AMD_VK64, RegView::Wow64_64);
    let err = repair(
        &active_mock,
        &reg_for(&active_reg, None),
        &env,
        &orphan_issue_id(VulkanArch::X64, AMD_VK64),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("active graphics card") && err.contains("Nothing was changed"),
        "{err}"
    );
    assert!(active_reg.recorded_deletes().is_empty());

    // 3. Entry already removed -> NothingToRemove
    let gone_mock = MockCommandRunner::new();
    let gone_reg = InMemoryRegistryStore::new();
    let res = repair_status(
        &gone_mock,
        &reg_for(&gone_reg, None),
        &env,
        &orphan_issue_id(VulkanArch::X64, OLD_NV_VK64),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)), "{res:?}");
}

const UNICODE_ICD_PATHS: [&str; 3] = [
    r"C:\Users\Łukasz\Drivers\vk_pl.json",
    r"C:\Драйверы\Вулкан\vk_ru.json",
    r"C:\ドライバ\火山\vk_jp.json",
];

#[test]
fn x86_wow64_redirects_system32_manifest_and_absolute_library_to_syswow64() {
    let tmp = TempDir::new("vulkan_wow64");
    let fs = TempVulkanFs::new(tmp.path().to_path_buf());

    // 1. 32-bit manifest registered under C:\Windows\System32\nv-vk32.json
    //    whose real manifest and relative DLL live in C:\Windows\SysWOW64\.
    fs.write(
        r"C:\Windows\SysWOW64\nv-vk32.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\nvoglv32.dll"}}"#,
    );
    fs.write(r"C:\Windows\SysWOW64\nvoglv32.dll", "dll32");

    // 2. 32-bit manifest outside System32 whose absolute library_path
    //    points to C:\WINDOWS\system32\igvk32.dll while the real 32-bit DLL
    //    lives in C:\Windows\SysWOW64\igvk32.dll.
    fs.write(
        r"C:\Drivers\Intel\igvk32.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\WINDOWS\\system32\\igvk32.dll"}}"#,
    );
    fs.write(r"C:\Windows\SysWOW64\igvk32.dll", "dll32");

    // 3. 32-bit manifest under System32\DriverStore (WOW64-exempt!) lives
    //    literally in System32\DriverStore, NOT SysWOW64\DriverStore.
    fs.write(
        r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\vk32.dll"}}"#,
    );
    fs.write(
        r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.dll",
        "dll32",
    );

    // 4. 32-bit manifest in System32 whose file ONLY exists in native
    //    System32 (missing in SysWOW64) -> genuinely broken for 32-bit apps.
    fs.write(
        r"C:\Windows\System32\only64.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":".\\only64.dll"}}"#,
    );

    // 5. 32-bit manifest with absolute System32 library_path missing from
    //    SysWOW64 (even though a 64-bit DLL exists in System32).
    fs.write(
        r"C:\Drivers\Broken32\vk.json",
        r#"{"file_format_version":"1.0.0","ICD":{"library_path":"C:\\Windows\\System32\\missing32.dll"}}"#,
    );
    fs.write(r"C:\Windows\System32\missing32.dll", "dll64");

    let env = make_env(fs);

    // Healthy x86 entries via WOW64 redirection (no false positives)
    for path in [
        r"C:\Windows\System32\nv-vk32.json",
        r"c:\WINDOWS\system32\nv-vk32.json",
        r"C:\Drivers\Intel\igvk32.json",
        r"C:\Windows\System32\DriverStore\FileRepository\gpu.inf_amd64_1234\vk32.json",
    ] {
        assert_eq!(
            check_icd_entry(&env, VulkanArch::X86, path),
            None,
            "x86 entry must resolve healthy: {path}"
        );
    }

    // Missing from SysWOW64 -> broken for x86 (with SysWOW64 resolved_path)
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X86, r"C:\Windows\System32\only64.json"),
        Some(BrokenReason::ManifestMissing)
    );
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X86, r"C:\Drivers\Broken32\vk.json"),
        Some(BrokenReason::LibraryMissing {
            library_path_raw: r"C:\Windows\System32\missing32.dll".to_string(),
            resolved_path: PathBuf::from(r"C:\Windows\SysWOW64\missing32.dll"),
        })
    );

    // 64-bit entries must NEVER redirect System32 -> SysWOW64
    assert_eq!(
        check_icd_entry(&env, VulkanArch::X64, r"C:\Windows\System32\nv-vk32.json"),
        Some(BrokenReason::ManifestMissing)
    );
}

#[test]
fn active_gpu_ownership_matches_wow64_equivalent_system32_and_syswow64_paths() {
    let gpu = ActiveGpuContext {
        card: ogl::card(),
        driver_key: ogl::KEY.to_string(),
        provider: "AMD".to_string(),
        driver_version: "1.0".to_string(),
        inf_path: "oem.inf".to_string(),
        vulkan_manifests: vec![canonical_compare_path(r"C:\Windows\SysWOW64\nv-vk32.json")],
        driver_store_packages: Vec::new(),
    };
    let broken_sys32 = BrokenVulkanIcd {
        arch: VulkanArch::X86,
        manifest_path: r"C:\Windows\System32\nv-vk32.json".to_string(),
        reason: BrokenReason::ManifestMissing,
    };
    assert!(
        gpu.owns_broken_icd(&broken_sys32, Path::new(r"C:\Windows")),
        "active GPU's SysWOW64 VulkanDriverNameWow must match x86 System32 entry"
    );

    let broken_x64 = BrokenVulkanIcd {
        arch: VulkanArch::X64,
        manifest_path: r"C:\Windows\System32\nv-vk32.json".to_string(),
        reason: BrokenReason::ManifestMissing,
    };
    assert!(
        !gpu.owns_broken_icd(&broken_x64, Path::new(r"C:\Windows")),
        "64-bit System32 entry must not alias SysWOW64"
    );
}

#[cfg(windows)]
#[test]
fn winreg_helpers_preserve_non_oem_unicode_paths_in_isolated_temp_hive() {
    let dir = TempDir::new("vulkan_unicode_hive");
    let hive_path = dir.join("vulkan_test.dat");
    let root = winreg::RegKey::load_app_key(&hive_path, false).expect("load temp app hive");
    let (drivers_key, _) = root
        .create_subkey(r"Khronos\Vulkan\Drivers")
        .expect("create Drivers key");

    for path in UNICODE_ICD_PATHS {
        drivers_key
            .set_value(path, &0u32)
            .expect("write unicode DWORD");
    }

    let read = registry::read_all_values_from_regkey(&drivers_key);
    let active = active_icd_paths(&read);
    for path in UNICODE_ICD_PATHS {
        assert!(
            active.iter().any(|p| p == path),
            "UTF-16 winreg read must preserve {path:?}; got {active:?}"
        );
        assert!(
            registry::read_value_from_regkey(&drivers_key, path)
                .unwrap()
                .is_some(),
            "read_value_from_regkey must find {path:?}"
        );
    }

    // Delete each Unicode value and verify exact UTF-16 read-back reports None.
    for path in UNICODE_ICD_PATHS {
        drivers_key
            .delete_value(path)
            .expect("delete unicode value");
        assert!(
            registry::read_value_from_regkey(&drivers_key, path)
                .unwrap()
                .is_none(),
            "read_value_from_regkey must return None after deleting {path:?}"
        );
    }
}

#[tokio::test]
async fn repair_uses_utf16_registry_readback_for_non_oem_unicode_paths() {
    let tmp = TempDir::new("vulkan_unicode_repair");

    for unicode_path in UNICODE_ICD_PATHS {
        let id = orphan_issue_id(VulkanArch::X64, unicode_path);

        // 1. Delete succeeds, but value actually REMAINS in the UTF-16
        //    registry store. repair_status MUST catch that the entry is still
        //    present and MUST NOT fall back to reg.exe query.
        let sticky_store = Arc::new(InMemoryRegistryStore::new());
        sticky_store.insert_dword(VULKAN_DRIVERS_KEY_X64, unicode_path, 0);
        sticky_store.make_delete_sticky(
            VULKAN_DRIVERS_KEY_X64,
            Some(unicode_path),
            RegView::Default,
        );
        let env = make_env(TempVulkanFs::new(tmp.path().to_path_buf()))
            .with_registry(sticky_store.clone());
        let mock = MockCommandRunner::new();
        mock.set_devices(vec![ogl::card()]);
        ogl::answer_for_the_key(&mock, &[]);

        let err = repair_status(&mock, &reg_for(&sticky_store, None), &env, &id, None)
            .await
            .expect_err("must detect undeleted Unicode value via UTF-16 read-back");
        assert!(err.contains("still present"), "{err}");
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.starts_with(&format!("reg.exe query {VULKAN_DRIVERS_KEY_X64}"))),
            "must not fall back to OEM-mangling reg.exe query when UTF-16 store is active: {:?}",
            mock.executed()
        );

        // 2. Real in-memory delete removes the exact UTF-16 value -> repair succeeds cleanly.
        let store = Arc::new(InMemoryRegistryStore::new());
        store.insert_dword(VULKAN_DRIVERS_KEY_X64, unicode_path, 0);
        let env_ok =
            make_env(TempVulkanFs::new(tmp.path().to_path_buf())).with_registry(store.clone());
        let res = repair_status(&mock, &reg_for(&store, None), &env_ok, &id, None)
            .await
            .expect("Unicode orphan repair should succeed");
        assert!(matches!(res, Repaired::Changed(_)), "{res:?}");
        assert_eq!(
            store.get_value_sync(VULKAN_DRIVERS_KEY_X64, unicode_path, RegView::Default),
            None
        );
        assert_eq!(
            sticky_store.get_value_sync(VULKAN_DRIVERS_KEY_X64, unicode_path, RegView::Default),
            Some(RegData::Dword(0))
        );
    }
}
