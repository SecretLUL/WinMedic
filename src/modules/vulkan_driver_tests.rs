use super::*;
use crate::modules::opengl_driver::test_support as ogl;
use crate::safety::reg_backup::test_support::text_of;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::decode_output;
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;
use std::collections::HashSet;

const MISSING_DE: &[u8] =
    include_bytes!("../../tests/fixtures/console/reg_query_missing_key_de.bin");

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

fn missing_key_output() -> CmdOutput {
    CmdOutput::with_output(1, "\r\n\r\n", decode_output(MISSING_DE))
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

    let mock = MockCommandRunner::new();
    mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X64}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X64,
            &[
                (AMD_VK64, "REG_DWORD", "0x0"),
                (OLD_NV_VK64, "REG_DWORD", "0x0"),
                (r"C:\Disabled\old.json", "REG_DWORD", "0x1"),
            ],
        )),
    );
    mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X86}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X86,
            &[
                (AMD_VK32, "REG_DWORD", "0x0"),
                (OLD_NV_VK32, "REG_DWORD", "0x0"),
            ],
        )),
    );
    ogl::answer_for_the_key(&mock, &[]);

    let issues = findings(&mock, &env, &[ogl::card()], "devices", true)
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
    let mock = MockCommandRunner::new();
    mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X64}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X64,
            &[(&in_own_pkg, "REG_DWORD", "0x0")],
        )),
    );
    mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X86}"),
        missing_key_output(),
    );
    ogl::answer_for_the_key(&mock, &[]);

    let issues = findings(&mock, &env, &[ogl::card()], "devices", true)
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
    let empty_mock = MockCommandRunner::new();
    empty_mock.add_response("reg.exe query", missing_key_output());
    assert!(
        findings(&empty_mock, &env, &[], "devices", true)
            .await
            .unwrap()
            .is_empty()
    );

    // Access denied on Vulkan key -> Err (Unchecked)
    let denied_vk = MockCommandRunner::new();
    denied_vk.add_response(
        "reg.exe query",
        CmdOutput::with_output(1, "", "FEHLER: Zugriff verweigert"),
    );
    assert!(
        findings(&denied_vk, &env, &[], "devices", true)
            .await
            .is_err()
    );

    // Access denied on active GPU driver key -> Err (must never misclassify as orphaned)
    let denied_gpu = MockCommandRunner::new();
    denied_gpu.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X64}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X64,
            &[(AMD_VK64, "REG_DWORD", "0x0")],
        )),
    );
    denied_gpu.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X86}"),
        missing_key_output(),
    );
    denied_gpu.add_response(
        format!("query {}", ogl::KEY),
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    assert!(
        findings(&denied_gpu, &env, &[ogl::card()], "devices", true)
            .await
            .is_err()
    );
}

fn repairable_orphan_mock(key: &str, value_name: &str) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.set_devices(vec![ogl::card()]);
    ogl::answer_for_the_key(&mock, &[]);
    // After reg delete, querying the specific value returns missing (exit 1).
    mock.add_response_after(
        "reg.exe delete",
        format!("query {key} /v {value_name}"),
        missing_key_output(),
    );
    mock.add_response(
        format!("query {key} /v {value_name}"),
        CmdOutput::ok(reg_query_vulkan(key, &[(value_name, "REG_DWORD", "0x0")])),
    );
    mock.add_response(
        format!("query {key}"),
        CmdOutput::ok(reg_query_vulkan(key, &[(value_name, "REG_DWORD", "0x0")])),
    );
    mock.add_response("reg.exe delete", CmdOutput::ok(""));
    mock
}

#[tokio::test]
async fn repair_backs_up_deletes_and_reads_back_orphaned_icd() {
    let tmp = TempDir::new("vulkan_repair_ok");
    let backups = tmp.path().join("backups");
    let env = make_env(TempVulkanFs::new(tmp.path().join("fs")));
    let mock = repairable_orphan_mock(VULKAN_DRIVERS_KEY_X64, OLD_NV_VK64);
    let id = orphan_issue_id(VulkanArch::X64, OLD_NV_VK64);

    let res = repair_status(&mock, &env, &id, Some(&backups))
        .await
        .unwrap();
    assert!(
        matches!(&res, Repaired::Changed(msg) if msg.contains("nv-vk64.json") && msg.contains("registry backups")),
        "{res:?}"
    );

    let executed = mock.executed();
    let del_pos = executed
        .iter()
        .position(|c| c == &format!("reg.exe delete {VULKAN_DRIVERS_KEY_X64} /v {OLD_NV_VK64} /f"))
        .expect("reg delete executed");
    let readback_pos = executed
        .iter()
        .rposition(|c| c == &format!("reg.exe query {VULKAN_DRIVERS_KEY_X64} /v {OLD_NV_VK64}"))
        .expect("readback query executed");
    assert!(readback_pos > del_pos, "{executed:?}");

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
    let mock = repairable_orphan_mock(VULKAN_DRIVERS_KEY_X86, OLD_NV_VK32);
    let msg = repair(&mock, &env, &id, None).await.unwrap();
    assert!(!msg.contains("backups"), "{msg}");
    assert!(
        mock.executed()
            .iter()
            .any(|c| c.starts_with("reg.exe delete"))
    );

    // Backup fails (e.g. value query fails inside export_value_with) -> abort before delete.
    let fail_mock = MockCommandRunner::new();
    fail_mock.set_devices(vec![ogl::card()]);
    ogl::answer_for_the_key(&fail_mock, &[]);
    fail_mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X86} /v {OLD_NV_VK32}"),
        CmdOutput::with_output(1, "", "ERROR: Access is denied."),
    );
    fail_mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X86}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X86,
            &[(OLD_NV_VK32, "REG_DWORD", "0x0")],
        )),
    );
    let backups = tmp.path().join("backups_fail");
    let err = repair(&fail_mock, &env, &id, Some(&backups))
        .await
        .unwrap_err();
    assert!(
        err.starts_with("Aborted:") && err.ends_with("Nothing was changed."),
        "{err}"
    );
    assert!(
        !fail_mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe delete"))
    );
}

#[tokio::test]
async fn repair_fails_honestly_if_value_remains_after_delete_or_belongs_to_active_gpu() {
    let tmp = TempDir::new("vulkan_repair_guardrails");
    let env = make_env(TempVulkanFs::new(tmp.path().join("fs")));

    // 1. Value still reads back after reg delete -> Err
    let stuck = MockCommandRunner::new();
    stuck.set_devices(vec![ogl::card()]);
    ogl::answer_for_the_key(&stuck, &[]);
    stuck.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X64}"),
        CmdOutput::ok(reg_query_vulkan(
            VULKAN_DRIVERS_KEY_X64,
            &[(OLD_NV_VK64, "REG_DWORD", "0x0")],
        )),
    );
    stuck.add_response("reg.exe delete", CmdOutput::ok(""));
    let err = repair(
        &stuck,
        &env,
        &orphan_issue_id(VulkanArch::X64, OLD_NV_VK64),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.contains("still present"), "{err}");

    // 2. Entry actually belongs to active AMD GPU -> refuse to delete
    let active_mock = repairable_orphan_mock(VULKAN_DRIVERS_KEY_X64, AMD_VK64);
    let err = repair(
        &active_mock,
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
    assert!(
        !active_mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe delete"))
    );

    // 3. Entry already removed -> NothingToRemove
    let gone_mock = MockCommandRunner::new();
    gone_mock.add_response(
        format!("query {VULKAN_DRIVERS_KEY_X64}"),
        missing_key_output(),
    );
    let res = repair_status(
        &gone_mock,
        &env,
        &orphan_issue_id(VulkanArch::X64, OLD_NV_VK64),
        None,
    )
    .await
    .unwrap();
    assert!(matches!(res, Repaired::NothingToRemove(_)), "{res:?}");
}
