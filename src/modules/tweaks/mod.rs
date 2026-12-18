//! Damage left behind by tweak, debloat and "privacy" tools.
//!
//! The commonest reason a Windows PC half-works without anything in it being
//! corrupt: a script switched off a service something else depends on, a
//! policy points Windows Update at a server that does not exist, or a hosts
//! entry sends the update endpoints to 0.0.0.0. None of it is visible from the
//! symptom — "the Store will not open", "updates fail with 0x8024..." — and
//! none of it is fixed by DISM or SFC, because nothing is broken: everything is
//! doing exactly what it was told.
//!
//! Every one of these was somebody's decision, so the policy and hosts findings
//! start unticked. Only the services whose loss breaks something basic — no
//! network, no sound, no updates — are ticked by default.

mod bcd;
pub mod bcd_hypervisor;
mod defender;
mod devices;
pub mod file_assoc_logon;
pub mod firewall;
mod hosts;
pub mod hvci_blockers;
pub mod installer_lock;
pub mod path_env;
mod policies;
mod profiles;
pub mod secure_boot_ca;
/// Why a service cannot start, down to the device, for the tweaks check.
pub mod service_chain;
mod services;
mod shell_tools;
pub mod system_acls;
mod tls;
pub mod uac_pol;

#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;

pub use crate::utils::registry::{WU_POLICY_KEY, drivers_excluded_from_updates};
pub use bcd::{
    BCD_NO_INTEGRITY_CHECKS_ID, BCD_NUMPROC_ID, BCD_REMOVE_MEMORY_ID, BCD_SAFE_BOOT_ID,
    BCD_TEST_SIGNING_ID, BCD_TRUNCATE_MEMORY_ID, BCD_TYPE_NO_INTEGRITY_CHECKS, BCD_TYPE_NUMPROC,
    BCD_TYPE_REMOVE_MEMORY, BCD_TYPE_SAFE_BOOT, BCD_TYPE_TEST_SIGNING, BCD_TYPE_TRUNCATE_MEMORY,
    BCD_TYPE_USE_PLATFORM_CLOCK, BCD_USE_PLATFORM_CLOCK_ID, BcdHit, BcdState, CpuCountSource,
    bcd_hits, parse_bcd_wmi_json, parse_bcdedit_enum, parse_smbios_type4_threads, real_cpu_count,
};
pub use defender::{
    BroadDefenderExclusions, DEFENDER_BROAD_EXCLUSIONS_ID, DEFENDER_OFF, DEFENDER_POLICY_KEY,
    DefenderExclusions, DefenderStatus, broad_defender_exclusions, defender_policy_hit,
    is_broad_exclusion_extension, is_broad_exclusion_path, parse_defender_exclusions_json,
    parse_defender_status, parse_entra_joined, policy_defender_exclusions,
};
pub(crate) use devices::device_name;
pub use devices::{SPLIT_THRESHOLD_ID, keeps_services_grouped};
pub use hosts::{HostsBlock, hosts_blocks, is_needed_endpoint, unblock_hosts};
pub use policies::{PolicyHit, WU_CHECK_HIDDEN, policy_hits, store_policies_apply};
pub use profiles::{TEMP_PROFILE_ID, TempProfileFinding, find_temp_profile, is_temp_profile_path};
pub use services::{WirelessHardware, parse_wireless_hardware};
pub use shell_tools::{
    IFEO_ID_PREFIX, POLICY_APP_PRIVACY_CAMERA_ID, POLICY_APP_PRIVACY_MIC_ID, POLICY_DISABLE_CMD_ID,
    POLICY_DISABLE_REGEDIT_ID, POLICY_DISABLE_TASKMGR_ID, WINLOGON_SHELL_ID, ifeo_issue_id,
    ifeo_key, is_default_winlogon_shell, orphaned_debugger_target, tool_and_privacy_policy_hits,
};
pub use tls::{
    POLICY_DISABLE_ROOT_AUTO_UPDATE_ID, TLS12_DISABLED_ID, Tls12DisabledState,
    auth_root_policy_hit, tls12_client_state,
};

use bcd::{
    BCD_ID_PREFIX, BCD_WMI_SCRIPT, bcd_element_for_issue, bcd_element_still_active,
    parse_bcd_wmi_fallback_cpus,
};
use defender::{DEFENDER_EXCLUSIONS_SCRIPT, DEFENDER_STATUS_SCRIPT, POLICY_REFRESH_ARGS};
use devices::{
    CHAIN_ID_PREFIX, CONTROL_KEY, DEFAULT_SPLIT_THRESHOLD_KB, DEVICE_DISABLED, DEVICE_ID_PREFIX,
    ENUM_KEY, NEEDS_RESTART, SPLIT_THRESHOLD, chain_details, chain_issue_id, core_device,
    device_issue_id, driver_off_issue_id, enable_device_script, head_name,
};
use hosts::replace_file;
use policies::{CURRENT_VERSION_KEY, STORE_POLICY_KEY, is_value_set_in_preg, policy_benefit};
use profiles::PROFILE_LIST_KEY;
use services::{
    CONDITIONAL_SERVICES, CORE_SERVICES, CoreService, HardwareRequirement, StartMode,
    WIRELESS_HARDWARE_SCRIPT, service_benefit, service_for_issue, service_issue_id, service_key,
};
use shell_tools::{
    APP_PRIVACY_POLICY_KEY, HKCU_SYSTEM_POLICY_KEY, HKCU_WINDOWS_SYSTEM_POLICY_KEY,
    HKLM_SYSTEM_POLICY_KEY, HKLM_WINDOWS_SYSTEM_POLICY_KEY, IFEO_CORE_TOOLS, WINLOGON_KEY,
    disable_regedit_policy_hit, ifeo_tool_for_issue, is_winlogon_shell_missing_target,
};
use tls::{AUTH_ROOT_POLICY_KEY, TLS12_CLIENT_KEY};

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::pnp::{PnpDevice, Remedy, meaning, remedy};
use crate::utils::registry;
use crate::utils::service::{self, SERVICE_DISABLED};
use crate::utils::system_info::{DriveTypeSource, RamSource, real_drive_type, real_ram};
use service_chain::{Chain, DriverOff};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub struct TweaksModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    hosts_path: PathBuf,
    local_policy_path: PathBuf,
    user_policy_path: PathBuf,
    backup_dir: PathBuf,
    /// How long Defender gets to switch its protection on after the policy
    /// is gone, before each of three looks.
    defender_wait: Duration,
    ram: RamSource,
    drive_type: DriveTypeSource,
    cpu_count: CpuCountSource,
    windows_root: PathBuf,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
    /// Optional direct Win32 registry seam bypassing `reg.exe` for reading and
    /// removing `DisableRegistryTools` (which causes `reg.exe` to refuse every
    /// subcommand). Enabled automatically for the production runner and kept
    /// `None` in `with_paths` unless a test installs a mock backend.
    direct_reg: Option<Arc<dyn registry::DirectRegistry>>,
    /// Optional Win32 directory ACL inspector for critical system folders
    /// (`C:\`, `Windows`, `System32`, `Program Files`, `ProgramData`). Enabled
    /// automatically for the production runner and kept `None` in `with_paths`
    /// unless a test injects a mock inspector.
    acl_inspector: Option<Arc<dyn system_acls::AclInspector>>,
    /// Injectable seams for UAC (`EnableLUA`), local Group Policy
    /// (`Registry.pol`), and orphaned third-party AV checks. Enabled
    /// automatically for the production runner and kept inert in `with_paths`.
    uac_pol_seams: uac_pol::UacPolSeams,
}

struct PolicyScanOutcome {
    hits: Vec<PolicyHit>,
    error: Option<String>,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check
// finished. Policies left alone because the PC is in a domain or joined
// to Entra ID are not here: that is a verdict, not a gap.
const CORE_SERVICES_NOT_CHECKED: &str =
    "Some core Windows services were not checked: their start types could not be read.";
const CONDITIONAL_SERVICES_NOT_CHECKED: &str = "Wireless and Bluetooth services were not checked: physical adapter hardware could not be queried.";
const SYSTEM_DEVICES_NOT_CHECKED: &str =
    "Windows' system devices were not checked: Windows did not list the devices.";
const SERVICE_CHAINS_NOT_CHECKED: &str = "Services that stopped with an error were not followed to their devices: Windows did not list the services.";
const SERVICE_GROUPING_NOT_CHECKED: &str =
    "How Windows groups its services was not checked: the setting could not be read.";
const POLICIES_NOT_CHECKED: &str =
    "Windows Update, Store and Defender policies were not checked: they could not be read.";
const MEMBERSHIP_NOT_KNOWN: &str = "Windows Update, Store and Defender policies were not checked: Windows did not say whether this PC belongs to an organisation.";
const DEFENDER_POLICY_NOT_CHECKED: &str = "A policy that switches Defender off was not judged: neither Defender nor Windows Security answered.";
const DEFENDER_EXCLUSIONS_NOT_CHECKED: &str =
    "Windows Defender exclusions were not checked: Defender preferences could not be read.";
const BCD_NOT_CHECKED: &str = "Boot configuration (BCD / msconfig) settings were not checked: neither WMI BcdStore nor bcdedit answered.";
const PROFILES_NOT_CHECKED: &str =
    "User profile status was not checked: ProfileList could not be read.";
const SHELL_TOOLS_NOT_CHECKED: &str = "Shell and tool locks (IFEO / Winlogon) were not checked: their registry keys could not be read.";
const TLS_NOT_CHECKED: &str =
    "TLS 1.2 client settings were not checked: SCHANNEL registry keys could not be read.";
const HOSTS_NOT_CHECKED: &str = "The hosts file was not checked: it could not be read.";

impl TweaksModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let root = crate::utils::cmd::windows_root();
        let has_real_registry = runner.registry_string_values("").is_some();
        let module = Self::with_paths(
            config,
            runner,
            root.join(r"System32\drivers\etc\hosts"),
            root.join(r"System32\GroupPolicy\Machine\Registry.pol"),
            RegBackupManager::new().backup_dir().to_path_buf(),
        )
        .with_user_policy_path(root.join(r"System32\GroupPolicy\User\Registry.pol"));
        if has_real_registry {
            module
                .with_direct_registry(Arc::new(registry::Win32DirectRegistry))
                .with_acl_inspector(Arc::new(system_acls::Win32AclInspector))
                .with_uac_pol_seams(uac_pol::UacPolSeams::production())
        } else {
            module
        }
    }

    /// For tests: a hosts file, a local policy file and a backup directory
    /// other than the machine's own.
    pub fn with_paths(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        hosts_path: PathBuf,
        local_policy_path: PathBuf,
        backup_dir: PathBuf,
    ) -> Self {
        let user_policy_path = local_policy_path.with_file_name("UserRegistry.pol");
        Self {
            config,
            runner,
            hosts_path,
            local_policy_path,
            user_policy_path,
            backup_dir,
            defender_wait: Duration::from_secs(5),
            ram: real_ram(),
            drive_type: real_drive_type(),
            cpu_count: real_cpu_count(),
            windows_root: crate::utils::cmd::windows_root(),
            not_checked: Default::default(),
            direct_reg: None,
            acl_inspector: None,
            uac_pol_seams: uac_pol::UacPolSeams::inert(),
        }
    }

    /// For tests (and production wiring): direct Win32 registry backend used
    /// for `DisableRegistryTools` so checks and repairs bypass `reg.exe`.
    pub fn with_direct_registry(mut self, direct_reg: Arc<dyn registry::DirectRegistry>) -> Self {
        self.direct_reg = Some(direct_reg);
        self
    }

    /// For tests (and production wiring): directory ACL inspector for critical
    /// Windows system folders.
    pub fn with_acl_inspector(mut self, acl_inspector: Arc<dyn system_acls::AclInspector>) -> Self {
        self.acl_inspector = Some(acl_inspector);
        self
    }

    /// For tests (and production wiring): OS seams for UAC (`EnableLUA`),
    /// local Group Policy (`Registry.pol`), and orphaned AV registration checks.
    pub fn with_uac_pol_seams(mut self, seams: uac_pol::UacPolSeams) -> Self {
        self.uac_pol_seams = seams;
        self
    }

    fn uac_pol_paths(&self) -> uac_pol::UacPolPaths {
        uac_pol::UacPolPaths::new(
            self.local_policy_path.clone(),
            self.user_policy_path.clone(),
            self.backup_dir.clone(),
            self.windows_root.clone(),
        )
    }

    /// For tests: override the local user Group Policy `User\Registry.pol` path.
    pub fn with_user_policy_path(mut self, path: PathBuf) -> Self {
        self.user_policy_path = path;
        self
    }

    /// For tests: do not wait for Defender.
    pub fn with_defender_wait(mut self, wait: Duration) -> Self {
        self.defender_wait = wait;
        self
    }

    /// For tests: a PC with this much memory.
    pub fn with_ram(mut self, ram: RamSource) -> Self {
        self.ram = ram;
        self
    }

    /// For tests: drive types (`GetDriveTypeW`) for IFEO/Winlogon path checks.
    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }

    /// For tests: logical CPU count fallback for `bcdedit /enum` parsing.
    pub fn with_cpu_count(mut self, cpu_count: CpuCountSource) -> Self {
        self.cpu_count = cpu_count;
        self
    }

    /// For tests: custom Windows root folder for `%SystemRoot%`/`explorer.exe`.
    pub fn with_windows_root(mut self, windows_root: PathBuf) -> Self {
        self.windows_root = windows_root;
        self
    }

    /// Defender's protection and the other antivirus, or `None` when the
    /// query did not run.
    async fn defender_status(&self) -> Option<DefenderStatus> {
        let out = self
            .runner
            .query_powershell(DEFENDER_STATUS_SCRIPT, Duration::from_secs(30))
            .await
            .ok()?;
        out.stdout
            .contains("MP|")
            .then(|| parse_defender_status(&out.stdout))
    }

    /// Whether real-time protection came on, looking three times.
    ///
    /// Defender does not notice a policy value deleted in the registry: it
    /// reads its policies again when Windows announces a policy refresh. On
    /// a real PC it stayed off for minutes after the delete and was on three
    /// seconds after `gpupdate /target:computer /force` (#296), so the
    /// refresh comes first. Whether gpupdate succeeded is not asked: the
    /// looks say whether protection is on.
    async fn defender_came_on(&self) -> bool {
        let _ = self
            .runner
            .run("gpupdate.exe", POLICY_REFRESH_ARGS, Duration::from_secs(60))
            .await;
        for _ in 0..3 {
            tokio::time::sleep(self.defender_wait).await;
            if self.defender_status().await.is_some_and(|s| s.realtime_on) {
                return true;
            }
        }
        false
    }

    /// Whether the PC is joined to a domain, whose administrators set these
    /// policies on purpose. `None` when WMI did not say.
    async fn part_of_domain(&self) -> Option<bool> {
        let out = self
            .runner
            .query_powershell(
                "(Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain",
                Duration::from_secs(10),
            )
            .await
            .ok()?;
        match out.stdout.trim() {
            "True" => Some(true),
            "False" => Some(false),
            _ => None,
        }
    }

    /// Whether the PC is joined to Entra ID (Azure AD), whose administrators
    /// set policies through Intune as a domain's do through group policy.
    ///
    /// `Win32_ComputerSystem.PartOfDomain` is False on a device joined to
    /// Entra ID only. Its update policies were reported as tweak damage (a
    /// WSUS server: critical), and a repair deleted values the management
    /// puts back. `None` when `dsregcmd` failed or did not report join status,
    /// matching [`Self::part_of_domain`] so policies are not judged without
    /// knowing whether this PC belongs to an organisation.
    async fn entra_joined(&self) -> Option<bool> {
        let out = self
            .runner
            .run("dsregcmd.exe", &["/status"], Duration::from_secs(15))
            .await
            .ok()?;
        if !out.success {
            return None;
        }
        parse_entra_joined(&out.stdout)
    }

    /// Read active `DisableRegistryTools` values directly via Win32 (`winreg`),
    /// bypassing `reg.exe`. Returns `None` when no direct registry backend is
    /// configured (i.e. `MockCommandRunner` tests without `with_direct_registry`).
    async fn read_disable_regedit_direct(
        &self,
    ) -> Option<Result<Vec<(&'static str, u32)>, String>> {
        let reg = self.direct_reg.clone()?;
        let res = tokio::task::spawn_blocking(move || {
            let mut active = Vec::new();
            for key in [HKCU_SYSTEM_POLICY_KEY, HKLM_SYSTEM_POLICY_KEY] {
                if let Some(val) = reg.read_dword(key, "DisableRegistryTools")?
                    && val != 0
                {
                    active.push((key, val));
                }
            }
            Ok(active)
        })
        .await
        .map_err(|e| format!("Direct registry read task failed: {e}"))
        .and_then(|inner| inner);
        Some(res)
    }

    async fn query_reg_policy_hits(&self) -> Result<Vec<PolicyHit>, String> {
        let wu = registry::query(&*self.runner, WU_POLICY_KEY, true)
            .await?
            .unwrap_or_default();
        let store = registry::query(&*self.runner, STORE_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let defender = registry::query(&*self.runner, DEFENDER_POLICY_KEY, true)
            .await?
            .unwrap_or_default();
        let hkcu_sys = registry::query(&*self.runner, HKCU_SYSTEM_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let hklm_sys = registry::query(&*self.runner, HKLM_SYSTEM_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let hkcu_win_sys = registry::query(&*self.runner, HKCU_WINDOWS_SYSTEM_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let hklm_win_sys = registry::query(&*self.runner, HKLM_WINDOWS_SYSTEM_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let app_privacy = registry::query(&*self.runner, APP_PRIVACY_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let auth_root = registry::query(&*self.runner, AUTH_ROOT_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        // Only asked when there is a Store policy to judge. Not read, it is
        // `None`, which judges none.
        let edition = if store.is_empty() {
            None
        } else {
            registry::query_value(&*self.runner, CURRENT_VERSION_KEY, "EditionID")
                .await
                .ok()
                .flatten()
                .map(|value| value.data)
        };
        let mut hits = policy_hits(&wu, &store, edition.as_deref());
        hits.extend(defender_policy_hit(&defender));
        hits.extend(tool_and_privacy_policy_hits(
            &hkcu_sys,
            &hklm_sys,
            &hkcu_win_sys,
            &hklm_win_sys,
            &app_privacy,
        ));
        hits.extend(auth_root_policy_hit(&auth_root));
        Ok(hits)
    }

    async fn scan_policy_hits(&self) -> PolicyScanOutcome {
        let mut hits = Vec::new();
        let mut error = None;

        // Check `DisableRegistryTools` directly via Win32 first so that when
        // it blocks `reg.exe`, WinMedic still surfaces `tweak_policy_disable_regedit`
        // for one-click repair instead of silently failing the entire policy scan.
        let direct_checked = if let Some(direct_res) = self.read_disable_regedit_direct().await {
            match direct_res {
                Ok(active) => {
                    let keys: Vec<&'static str> = active.into_iter().map(|(k, _)| k).collect();
                    if let Some(hit) = disable_regedit_policy_hit(&keys) {
                        hits.push(hit);
                    }
                }
                Err(e) => {
                    error = Some(e);
                }
            }
            true
        } else {
            false
        };

        match self.query_reg_policy_hits().await {
            Ok(reg_hits) => {
                for hit in reg_hits {
                    if direct_checked && hit.id == POLICY_DISABLE_REGEDIT_ID {
                        continue;
                    }
                    hits.push(hit);
                }
            }
            Err(e) => {
                if error.is_none() {
                    error = Some(e);
                }
            }
        }

        PolicyScanOutcome { hits, error }
    }

    /// Whether a `(key, value)` pair is actively set in the local Group Policy
    /// `Machine\Registry.pol` (for `HKLM`) or `User\Registry.pol` (for `HKCU`)
    /// file, which re-applies policies on the next policy refresh however often
    /// they are deleted from the registry.
    async fn first_local_policy_value<'a>(&self, values: &[(&'a str, &'a str)]) -> Option<&'a str> {
        let is_hklm = |key: &str| {
            let upper = key.to_ascii_uppercase();
            upper.starts_with(r"HKLM\") || upper.starts_with(r"HKEY_LOCAL_MACHINE\")
        };
        let is_hkcu = |key: &str| {
            let upper = key.to_ascii_uppercase();
            upper.starts_with(r"HKCU\") || upper.starts_with(r"HKEY_CURRENT_USER\")
        };

        let machine_path = values
            .iter()
            .any(|(key, _)| is_hklm(key))
            .then(|| self.local_policy_path.clone());
        let user_path = values
            .iter()
            .any(|(key, _)| is_hkcu(key))
            .then(|| self.user_policy_path.clone());

        let (machine_bytes, user_bytes) = tokio::task::spawn_blocking(move || {
            let machine = machine_path.and_then(|p| std::fs::read(&p).ok());
            let user = user_path.and_then(|p| std::fs::read(&p).ok());
            (machine, user)
        })
        .await
        .ok()?;

        for &(key, name) in values {
            if is_hklm(key)
                && let Some(bytes) = machine_bytes.as_deref()
                && is_value_set_in_preg(bytes, key, name)
            {
                return Some(name);
            }
            if is_hkcu(key)
                && let Some(bytes) = user_bytes.as_deref()
                && is_value_set_in_preg(bytes, key, name)
            {
                return Some(name);
            }
        }
        None
    }

    /// Unlock `DisableRegistryTools` directly via Win32 (`winreg`), bypassing
    /// `reg.exe` (which refuses both `reg export` and `reg delete` while
    /// `DisableRegistryTools` is active).
    async fn fix_disable_regedit_direct(
        &self,
        reg: Arc<dyn registry::DirectRegistry>,
    ) -> Result<String, String> {
        let active = self
            .read_disable_regedit_direct()
            .await
            .transpose()?
            .unwrap_or_default();
        if active.is_empty() {
            return Err("The policy is no longer set - nothing to change.".to_string());
        }

        let values: Vec<(&'static str, &'static str)> = active
            .iter()
            .map(|&(key, _)| (key, "DisableRegistryTools"))
            .collect();
        if let Some(name) = self.first_local_policy_value(&values).await {
            return Err(format!(
                "'{name}' is set in the local Group Policy, which would put it back at the next policy refresh. Nothing was changed; change the setting in gpedit.msc instead."
            ));
        }

        if self.config.auto_backup_registry {
            let backup_dir = self.backup_dir.clone();
            let to_backup = active.clone();
            tokio::task::spawn_blocking(move || {
                let backup = RegBackupManager::with_dir(backup_dir);
                for (key, val) in to_backup {
                    backup
                        .backup_dword_value(
                            key,
                            "DisableRegistryTools",
                            val,
                            "Before removing the policy behind 'Registry Editor is disabled by policy'",
                        )
                        .map_err(|e| {
                            format!(
                                "Aborted: the registry backup of '{key}' failed ({e}). Nothing was changed."
                            )
                        })?;
                }
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| format!("Aborted: registry backup task failed ({e}). Nothing was changed."))??;
        }

        let keys_to_delete: Vec<&'static str> = active.iter().map(|&(key, _)| key).collect();
        tokio::task::spawn_blocking(move || {
            for key in keys_to_delete {
                reg.delete_value(key, "DisableRegistryTools")
                    .map_err(|e| format!("Could not delete {key}\\DisableRegistryTools: {e}"))?;
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| format!("Registry delete task failed: {e}"))??;

        let remaining = self
            .read_disable_regedit_direct()
            .await
            .transpose()?
            .unwrap_or_default();
        if !remaining.is_empty() {
            return Err(
                "The values were deleted but the policy is still in effect - something re-applies it."
                    .to_string(),
            );
        }

        Ok(format!(
            "Removed {} policy value(s): {}.{}",
            values.len(),
            values
                .iter()
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", "),
            if self.config.auto_backup_registry {
                " A registry backup was taken first."
            } else {
                ""
            }
        ))
    }

    async fn fix_policy(&self, issue_id: &str) -> Result<String, String> {
        if issue_id == POLICY_DISABLE_REGEDIT_ID
            && let Some(reg) = self.direct_reg.clone()
        {
            return self.fix_disable_regedit_direct(reg).await;
        }

        let hit = self
            .query_reg_policy_hits()
            .await?
            .into_iter()
            .find(|hit| hit.id == issue_id)
            .ok_or_else(|| "The policy is no longer set - nothing to change.".to_string())?;

        if let Some(name) = self.first_local_policy_value(&hit.values).await {
            return Err(format!(
                "'{name}' is set in the local Group Policy, which would put it back at the next policy refresh. Nothing was changed; change the setting in gpedit.msc instead."
            ));
        }

        if self.config.auto_backup_registry {
            let backup = RegBackupManager::with_dir(self.backup_dir.clone());
            let mut keys: Vec<&str> = hit.values.iter().map(|(key, _)| *key).collect();
            keys.sort_unstable();
            keys.dedup();
            for key in keys {
                backup
                    .export_key_with(
                        &*self.runner,
                        key,
                        &format!("Before removing the policy behind '{}'", hit.title),
                    )
                    .await
                    .map_err(|e| {
                        format!(
                            "Aborted: the registry backup of '{key}' failed ({e}). Nothing was changed."
                        )
                    })?;
            }
        }

        for (key, name) in &hit.values {
            let out = self
                .runner
                .run(
                    "reg.exe",
                    &["delete", key, "/v", name, "/f"],
                    Duration::from_secs(10),
                )
                .await?;
            if !out.success {
                return Err(format!(
                    "Could not delete {key}\\{name}: {}",
                    out.stderr.trim()
                ));
            }
        }

        if self
            .query_reg_policy_hits()
            .await?
            .iter()
            .any(|still| still.id == issue_id)
        {
            return Err(
                "The values were deleted but the policy is still in effect - something re-applies it."
                    .to_string(),
            );
        }
        if issue_id == DEFENDER_OFF && !self.defender_came_on().await {
            return Err(format!(
                "Removed {}, but Defender's real-time protection is still off. Switch it on under Windows Security -> Virus & threat protection, or restart Windows and scan again.",
                hit.values
                    .iter()
                    .map(|(_, name)| *name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(format!(
            "Removed {} policy value(s): {}.{}",
            hit.values.len(),
            hit.values
                .iter()
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", "),
            if self.config.auto_backup_registry {
                " A registry backup was taken first."
            } else {
                ""
            }
        ))
    }

    async fn fix_service(&self, svc: &CoreService) -> Result<String, String> {
        if svc.start_in_registry {
            return self.fix_service_in_registry(svc).await;
        }
        let out = self
            .runner
            .run(
                "sc.exe",
                &["config", svc.name, "start=", svc.restore.sc_arg()],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "sc config {} failed: {}",
                svc.name,
                out.stdout.trim()
            ));
        }
        match service::start_type(&*self.runner, svc.name).await? {
            Some(st) if st != SERVICE_DISABLED => {}
            Some(_) => {
                return Err(format!(
                    "Windows accepted the change but '{}' is still disabled - a group policy may enforce it",
                    svc.name
                ));
            }
            None => {
                return Err(format!(
                    "Windows accepted the change for '{}' but its start type could not be verified (service not found)",
                    svc.name
                ));
            }
        }
        let set = format!(
            "'{}' is set to start {} again.",
            svc.display,
            svc.restore.label()
        );
        if svc.restore == StartMode::Demand {
            return Ok(set);
        }
        if !self.config.auto_restart_services {
            return Ok(format!(
                "{set} Starting it was skipped because 'Restart services automatically' is off in the settings; Windows starts it at the next start."
            ));
        }
        let _ = self
            .runner
            .run("net.exe", &["start", svc.name], Duration::from_secs(20))
            .await;
        match service::state(&*self.runner, svc.name).await {
            Ok(Some(service::SERVICE_RUNNING | service::SERVICE_START_PENDING)) => {
                Ok(format!("{set} It is now running."))
            }
            Ok(Some(state)) => Ok(format!(
                "{set} Starting it did not bring it to a running state yet (state {state}); Windows will start it at the next restart."
            )),
            Ok(None) | Err(_) => Ok(format!(
                "{set} Tried to start it, but its running state could not be verified; Windows will start it at the next restart."
            )),
        }
    }

    /// The service's `Start` in the registry, or `None` when it is not there
    /// as a number.
    async fn registry_start(&self, svc: &CoreService) -> Result<Option<u64>, String> {
        Ok(
            registry::query_value(&*self.runner, &service_key(svc), "Start")
                .await?
                .filter(|value| value.kind == "REG_DWORD")
                .and_then(|value| value.number()),
        )
    }

    /// Back up `Start` of a service `sc config` may not change, write the
    /// start type into it and read it back.
    ///
    /// The service manager keeps the start type it read when Windows
    /// started: `sc qc` goes on reporting the service disabled, and it cannot
    /// be started, until Windows restarts. So the registry is what is read
    /// back, and the finding waits for the restart.
    async fn fix_service_in_registry(&self, svc: &CoreService) -> Result<String, String> {
        let key = service_key(svc);
        let wanted = svc.restore.start_value();
        let label = svc.restore.label();
        match self.registry_start(svc).await? {
            Some(start) if start == wanted => {
                return Ok(format!(
                    "'{}' is already set to start {label} in the registry. Windows applies it when it restarts: restart Windows.",
                    svc.display
                ));
            }
            Some(_) => {}
            None => {
                return Err(format!(
                    "{key}\\Start could not be read. Nothing was changed."
                ));
            }
        }
        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_value_with(
                    &*self.runner,
                    &key,
                    "Start",
                    &format!(
                        "Before setting '{}' back to {label}; restoring it disables the service again at the next restart",
                        svc.display
                    ),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of {key}\\Start failed ({e}). Nothing was changed."
                    )
                })?;
        }
        let out = self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    &key,
                    "/v",
                    "Start",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &wanted.to_string(),
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not set {key}\\Start (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        match self.registry_start(svc).await? {
            Some(start) if start == wanted => Ok(format!(
                "'{}' is set to start {label} again in the registry. Windows applies it when it restarts: restart Windows.{}",
                svc.display,
                if self.config.auto_backup_registry {
                    " Its old setting is in the registry backups."
                } else {
                    ""
                }
            )),
            other => Err(format!(
                "{key}\\Start was set to {wanted} but reads {}.",
                other.map_or("nothing".to_string(), |start| start.to_string())
            )),
        }
    }

    /// The finding for the disabled service `svc`.
    fn service_issue(&self, svc: &CoreService) -> Issue {
        let benefit = service_benefit(svc.name);
        let issue = |risk, details: String, recommendation: String, steps| {
            Issue::new(
                service_issue_id(svc.name),
                self.id(),
                format!("Service '{}' is disabled", svc.display),
                "Tweaks & Policies",
                svc.severity,
                risk,
                format!(
                    "The service '{}' ({}) is disabled. {} Tweak and debloat tools switch it off; Windows never does.",
                    svc.display, svc.name, svc.breaks
                ),
                details,
                recommendation,
                steps,
            )
            .with_benefit(benefit)
        };
        let found = format!("sc qc {}: START_TYPE 4 (DISABLED)", svc.name);
        if !svc.start_in_registry {
            let mut steps = vec![format!(
                "sc config {} start= {}",
                svc.name,
                svc.restore.sc_arg()
            )];
            if svc.restore != StartMode::Demand && self.config.auto_restart_services {
                steps.push(format!("net start {}", svc.name));
            }
            let mut issue = issue(
                RiskScore::Medium,
                found,
                format!("Set '{}' back to {}", svc.display, svc.restore.label()),
                steps,
            );
            issue.is_selected = !svc.often_deliberate;
            return issue;
        }
        let key = service_key(svc);
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!("Back up Start of {key} to the registry backups"));
        }
        steps.push(format!(
            "reg add {key} /v Start /t REG_DWORD /d {} /f",
            svc.restore.start_value()
        ));
        steps.push("Read Start back from the registry".to_string());
        steps.push("Restart Windows: until then the service stays disabled".to_string());
        let mut issue = issue(
            // Takes effect only after a restart.
            RiskScore::High,
            format!(
                "{found}\nWindows does not let Administrators change it with sc config; the repair sets {key}\\Start"
            ),
            format!(
                "Set '{}' back to {} in the registry and restart Windows",
                svc.display,
                svc.restore.label()
            ),
            steps,
        )
        .with_requires_reboot(true);
        issue.is_selected = false;
        issue
    }

    /// What enabling `device` runs, for the plan of its repair.
    fn enable_steps(&self, device: &PnpDevice) -> Vec<String> {
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!(
                "Back up ConfigFlags of {ENUM_KEY}\\{} to the registry backups",
                device.instance_id
            ));
        }
        steps.push(format!(
            "Run {} (Device Manager: Enable device)",
            enable_device_script(&device.instance_id)
        ));
        steps.push("Check that the device no longer reports a problem".to_string());
        steps
    }

    /// The finding for `device`, if it is a Windows system device that is
    /// disabled. `chains` are the services it stops on this PC: they lead
    /// the description, and they make a hint a ticked warning, since they
    /// show what it breaks here.
    fn device_issue(&self, device: &PnpDevice, chains: &[&Chain]) -> Option<Issue> {
        if device.problem != DEVICE_DISABLED {
            return None;
        }
        let entry = core_device(&device.instance_id)?;
        let breaks_here = !chains.is_empty();
        let steps = self.enable_steps(device);
        let mut issue = Issue::new(
            device_issue_id(&device.instance_id),
            self.id(),
            format!("'{}' is disabled", entry.display),
            "Tweaks & Policies",
            if entry.known_fault || breaks_here {
                Severity::Warning
            } else {
                Severity::Info
            },
            RiskScore::Medium,
            if breaks_here {
                let sentences: Vec<String> = chains
                    .iter()
                    .map(|chain| chain.sentence(entry.display))
                    .collect();
                let known = if entry.known_fault { entry.breaks } else { "" };
                format!(
                    "{} This Windows device is disabled in Device Manager, which tuning tools do. {known}",
                    sentences.join(" ")
                )
                .trim_end()
                .to_string()
            } else {
                format!(
                    "This Windows device is disabled in Device Manager, which tuning tools do. {}",
                    entry.breaks
                )
            },
            format!(
                "Device: {}\nInstance ID: {}\nProblem code: {} (disabled){}",
                device.name,
                device.instance_id,
                device.problem,
                if breaks_here {
                    format!("\n{}", chain_details(chains))
                } else {
                    String::new()
                }
            ),
            format!("Enable '{}' again", entry.display),
            steps,
        )
        .with_benefit(RepairBenefit::Devices);
        issue.is_selected = entry.known_fault || breaks_here;
        Some(issue)
    }

    /// The finding for services that cannot start because of a device that
    /// has no finding of its own here.
    ///
    /// A disabled device is enabled like a Windows system device. The chain
    /// shows that a service needs it, not that nobody disabled it on
    /// purpose, so that repair starts unticked. For any other problem the
    /// finding is advice: whatever repairs the device is somewhere else.
    fn chain_issue(&self, device: &PnpDevice, chains: &[&Chain]) -> Issue {
        let name = device_name(device);
        let sentences: Vec<String> = chains.iter().map(|chain| chain.sentence(&name)).collect();
        let id = chain_issue_id(&device.instance_id);
        let title = format!("'{}' cannot start", head_name(chains[0]));
        if device.problem == DEVICE_DISABLED {
            let mut issue = Issue::new(
                id,
                self.id(),
                title,
                "Tweaks & Policies",
                Severity::Warning,
                RiskScore::Medium,
                format!(
                    "{} Enabling the device lets the service start. Leave this unticked if the device was disabled on purpose.",
                    sentences.join(" ")
                ),
                format!(
                    "Device: {}\nInstance ID: {}\nProblem code: {} (disabled)\n{}",
                    device.name,
                    device.instance_id,
                    device.problem,
                    chain_details(chains)
                ),
                format!("Enable '{name}' again"),
                self.enable_steps(device),
            )
            .with_benefit(RepairBenefit::Devices);
            issue.is_selected = false;
            return issue;
        }
        let (recommendation, step) = match remedy(device.problem) {
            Remedy::None => (
                format!("Fix '{name}' first: it {}", meaning(device.problem)),
                format!(
                    "Device Manager -> '{name}' ({}) -> Properties -> Device status",
                    device.instance_id
                ),
            ),
            _ => (
                format!("Repair '{name}' under Devices & Drivers"),
                format!(
                    "Run the repair of the finding about '{name}' under Devices & Drivers, then restart Windows"
                ),
            ),
        };
        Issue::new(
            id,
            self.id(),
            title,
            "Tweaks & Policies",
            Severity::Warning,
            RiskScore::Low,
            sentences.join(" "),
            chain_details(chains),
            recommendation,
            vec![step],
        )
        .with_advice_only()
    }

    /// The advice for the services that cannot start because the driver
    /// `chains` end at is switched off.
    ///
    /// Advice, not a repair: WinMedic does not know which start type the
    /// driver had, and Windows ships drivers switched off itself. In Windows
    /// Sandbox (2026-11-13) the advice was enough: with the driver set to
    /// start on demand, the service started at once, without a restart.
    fn driver_off_issue(&self, chains: &[&DriverOff]) -> Issue {
        let driver = &chains[0].driver;
        let label = chains[0].driver_label();
        let head = chains[0].head();
        let head_name = if head.display_name.is_empty() {
            &head.name
        } else {
            &head.display_name
        };
        let sentences: Vec<String> = chains.iter().map(|chain| chain.sentence()).collect();
        let details: Vec<String> = chains.iter().map(|chain| chain.details()).collect();
        Issue::new(
            driver_off_issue_id(driver),
            self.id(),
            format!("'{head_name}' cannot start"),
            "Tweaks & Policies",
            Severity::Warning,
            RiskScore::Low,
            format!(
                "{} WinMedic does not know which start type this driver had, so it changes nothing.",
                sentences.join(" ")
            ),
            format!(
                "Driver: {label}\nSTART_TYPE: 4 (switched off)\n{}",
                details.join("\n")
            ),
            format!(
                "Give the driver '{label}' its start type back, then start the service again"
            ),
            vec![
                format!(
                    "In a command prompt run as administrator: sc config {driver} start= demand (on demand; use the start type the driver had if you know it)"
                ),
                format!("Start '{head_name}' again, or restart Windows"),
            ],
        )
        .with_advice_only()
    }

    /// One advice finding per switched-off driver, however many services
    /// wait for it.
    fn driver_off_findings(&self, drivers_off: &[DriverOff]) -> Vec<Issue> {
        let mut drivers: Vec<&str> = Vec::new();
        for chain in drivers_off {
            if !drivers
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&chain.driver))
            {
                drivers.push(&chain.driver);
            }
        }
        drivers
            .into_iter()
            .map(|driver| {
                let chains: Vec<&DriverOff> = drivers_off
                    .iter()
                    .filter(|chain| chain.driver.eq_ignore_ascii_case(driver))
                    .collect();
                self.driver_off_issue(&chains)
            })
            .collect()
    }

    /// The findings about Windows system devices and the services that
    /// cannot start because of a device: one finding per device, never one
    /// for each, so no device is repaired twice.
    fn device_findings(&self, devices: &[PnpDevice], chains: &[Chain]) -> Vec<Issue> {
        let chains_of = |device: &PnpDevice| -> Vec<&Chain> {
            chains
                .iter()
                .filter(|chain| chain.device.instance_id == device.instance_id)
                .collect()
        };
        let mut issues = Vec::new();
        for device in devices {
            let its_chains = chains_of(device);
            if let Some(issue) = self.device_issue(device, &its_chains) {
                issues.push(issue);
            } else if !its_chains.is_empty() {
                issues.push(self.chain_issue(device, &its_chains));
            }
        }
        issues
    }

    /// Back up the device's `ConfigFlags`, enable it, and read its problem
    /// code again.
    ///
    /// A Windows system device is enabled for what it is. Any other device
    /// only while a service still cannot start because of it: that chain is
    /// the whole reason to touch it, so it is followed again here.
    async fn fix_device(&self, issue_id: &str) -> Result<String, String> {
        let devices = self.runner.connected_devices().await?;
        let for_chain = issue_id.starts_with(CHAIN_ID_PREFIX);
        let Some(device) = devices.iter().find(|device| {
            if for_chain {
                chain_issue_id(&device.instance_id) == issue_id
            } else {
                core_device(&device.instance_id).is_some()
                    && device_issue_id(&device.instance_id) == issue_id
            }
        }) else {
            return Ok("The device is no longer connected - nothing to change.".to_string());
        };
        let name = device_name(device);
        if device.problem != DEVICE_DISABLED {
            return Ok(format!(
                "'{name}' is no longer disabled - nothing to change."
            ));
        }
        let waiting = if for_chain {
            let chains = service_chain::failing_chains(&*self.runner, &devices)
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: could not check which services wait for '{name}' ({e}). Nothing was changed."
                    )
                })?;
            let Some(chain) = chains
                .iter()
                .find(|chain| chain.device.instance_id == device.instance_id)
            else {
                return Ok(format!(
                    "No service waits for '{name}' any more - nothing to change."
                ));
            };
            format!(
                " If '{}' is still stopped, restart Windows.",
                head_name(chain)
            )
        } else {
            String::new()
        };

        let key = format!("{ENUM_KEY}\\{}", device.instance_id);
        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_value_with(
                    &*self.runner,
                    &key,
                    "ConfigFlags",
                    &format!(
                        "Before enabling '{name}'; restoring it disables the device again at the next restart"
                    ),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of {key} failed ({e}). Nothing was changed."
                    )
                })?;
        }

        let out = self
            .runner
            .run_powershell(
                &enable_device_script(&device.instance_id),
                Duration::from_secs(60),
            )
            .await;
        let refusal = match &out {
            Ok(out) if !out.success => format!(" Enable-PnpDevice: {}", out.stderr.trim()),
            Err(e) => format!(" Enable-PnpDevice: {e}"),
            Ok(_) => String::new(),
        };

        let after = self
            .runner
            .connected_devices()
            .await?
            .into_iter()
            .find(|d| d.instance_id.eq_ignore_ascii_case(&device.instance_id));
        match after.map(|d| d.problem) {
            Some(0) => Ok(format!(
                "'{name}' is enabled again and works.{waiting}{} To disable it again: Device Manager -> right-click it -> Disable device.",
                if self.config.auto_backup_registry {
                    " Its old setting is in the registry backups."
                } else {
                    ""
                }
            )),
            Some(DEVICE_DISABLED) => Err(format!(
                "Windows did not enable '{name}'; it is still disabled.{refusal}"
            )),
            Some(NEEDS_RESTART) => Err(format!(
                "'{name}' is enabled, but Windows starts it only after a restart. Restart Windows."
            )),
            Some(code) => Err(format!(
                "'{name}' is enabled but reports problem code {code}: {}.",
                meaning(code)
            )),
            None => Err(format!(
                "'{name}' is no longer listed after it was enabled.{refusal}"
            )),
        }
    }

    /// `SvcHostSplitThresholdInKB` in KB, or `None` when it is not set and
    /// Windows uses its own.
    async fn split_threshold(&self) -> Result<Option<u64>, String> {
        Ok(
            registry::query_value(&*self.runner, CONTROL_KEY, SPLIT_THRESHOLD)
                .await?
                .filter(|value| value.kind == "REG_DWORD")
                .and_then(|value| value.number()),
        )
    }

    fn split_threshold_issue(&self, threshold_kb: u64, ram_bytes: u64) -> Issue {
        let gb = |kb: u64| kb as f64 / (1024.0 * 1024.0);
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!(
                "Back up {SPLIT_THRESHOLD} ({CONTROL_KEY}) to the registry backups"
            ));
        }
        steps.push(format!(
            "reg add {CONTROL_KEY} /v {SPLIT_THRESHOLD} /t REG_DWORD /d {DEFAULT_SPLIT_THRESHOLD_KB} /f"
        ));
        steps.push("Read the value back".to_string());
        steps.push("Restart Windows".to_string());
        let mut issue = Issue::new(
            SPLIT_THRESHOLD_ID,
            self.id(),
            "Windows services share their processes",
            "Tweaks & Policies",
            Severity::Warning,
            RiskScore::High,
            format!(
                "{SPLIT_THRESHOLD} is {:.1} GB, more than the {:.1} GB of memory Windows has, so services run grouped in shared processes, as on PCs with under 3.5 GB. One failing service can then take others with it, and report the wrong error. Tuning tools set it.",
                gb(threshold_kb),
                gb(ram_bytes / 1024)
            ),
            format!(
                "{CONTROL_KEY}\\{SPLIT_THRESHOLD} = {threshold_kb} KB\nMemory Windows has: {} KB",
                ram_bytes / 1024
            ),
            "Set it back to 3.5 GB, Windows' default, and restart Windows",
            steps,
        )
        .with_requires_reboot(true)
        .with_benefit(RepairBenefit::Memory);
        // Takes effect only after a restart.
        issue.is_selected = false;
        issue
    }

    /// Back the value up, set it back to 3.5 GB and read it back.
    async fn fix_split_threshold(&self) -> Result<String, String> {
        match self.split_threshold().await? {
            Some(kb) if keeps_services_grouped(kb, (self.ram)()) => {}
            _ => {
                return Ok(format!(
                    "{SPLIT_THRESHOLD} no longer keeps services together - nothing to change."
                ));
            }
        }
        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_value_with(
                    &*self.runner,
                    CONTROL_KEY,
                    SPLIT_THRESHOLD,
                    &format!("Before setting {SPLIT_THRESHOLD} back to 3.5 GB"),
                )
                .await
                .map_err(|e| {
                    format!("Aborted: the registry backup failed ({e}). Nothing was changed.")
                })?;
        }
        let out = self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    CONTROL_KEY,
                    "/v",
                    SPLIT_THRESHOLD,
                    "/t",
                    "REG_DWORD",
                    "/d",
                    &DEFAULT_SPLIT_THRESHOLD_KB.to_string(),
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not set {SPLIT_THRESHOLD} (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        match self.split_threshold().await? {
            Some(DEFAULT_SPLIT_THRESHOLD_KB) => Ok(format!(
                "{SPLIT_THRESHOLD} is back at 3.5 GB. Restart Windows so that services run in processes of their own again."
            )),
            other => Err(format!(
                "{SPLIT_THRESHOLD} was set to {DEFAULT_SPLIT_THRESHOLD_KB} but reads {}.",
                other.map_or("nothing".to_string(), |kb| kb.to_string())
            )),
        }
    }

    /// Read `{current}` BCD settings language-independently via WMI
    /// `ROOT\WMI` `BcdStore`, falling back to `bcdedit.exe /enum {current}`
    /// when WMI is unavailable.
    async fn read_bcd_state(&self) -> Result<BcdState, String> {
        let (wmi_err, wmi_cpus) = match self
            .runner
            .query_powershell(BCD_WMI_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(out) if out.success => match parse_bcd_wmi_json(&out.stdout) {
                Ok(state) => return Ok(state),
                Err(e) => (e, parse_bcd_wmi_fallback_cpus(&out.stdout)),
            },
            Ok(out) => (
                format!(
                    "BcdStore WMI failed (exit code {:?}): {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
                0,
            ),
            Err(e) => (e, 0),
        };

        let out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/enum", "{current}"],
                Duration::from_secs(15),
            )
            .await
            .map_err(|e| format!("{wmi_err}; bcdedit fallback failed: {e}"))?;
        if !out.success {
            return Err(format!(
                "{wmi_err}; bcdedit /enum {{current}} failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        let logical_cpus = wmi_cpus.max((self.cpu_count)());
        parse_bcdedit_enum(&out.stdout, logical_cpus)
            .map_err(|e| format!("{wmi_err}; bcdedit fallback failed: {e}"))
    }

    fn bcd_issue(&self, hit: &BcdHit) -> Issue {
        let severity = if hit.id == BCD_TEST_SIGNING_ID {
            Severity::Info
        } else {
            Severity::Warning
        };
        let mut steps = vec![format!(
            "Back up the current BCD store via bcdedit /export into {}",
            self.backup_dir.display()
        )];
        if matches!(hit.id, BCD_TEST_SIGNING_ID | BCD_NO_INTEGRITY_CHECKS_ID) {
            steps.push(
                "Suspend BitLocker protection for one reboot if active on the system volume (manage-bde -protectors -disable <drive> -rc 1)"
                    .to_string(),
            );
        }
        steps.push(format!("bcdedit /deletevalue {{current}} {}", hit.element));
        steps.push(format!(
            "Read {{current}} back and confirm '{}' is cleared",
            hit.element
        ));
        steps.push("Restart Windows for the boot configuration change to take effect".to_string());

        let mut issue = Issue::new(
            hit.id,
            self.id(),
            hit.title.clone(),
            "Tweaks & Policies",
            severity,
            RiskScore::High,
            hit.description.clone(),
            hit.details.clone(),
            hit.recommendation.clone(),
            steps,
        )
        .with_requires_reboot(true);
        let benefit = match hit.id {
            BCD_TRUNCATE_MEMORY_ID | BCD_REMOVE_MEMORY_ID => Some(RepairBenefit::Memory),
            BCD_SAFE_BOOT_ID => Some(RepairBenefit::FreshStart),
            BCD_NUMPROC_ID | BCD_USE_PLATFORM_CLOCK_ID => Some(RepairBenefit::WindowsParts),
            _ => None,
        };
        if let Some(b) = benefit {
            issue = issue.with_benefit(b);
        }
        issue.is_selected = false;
        issue
    }

    async fn fix_bcd(&self, issue_id: &str) -> Result<String, String> {
        let element = bcd_element_for_issue(issue_id)
            .ok_or_else(|| format!("Unknown BCD issue id: {issue_id}"))?;
        let before = self.read_bcd_state().await?;
        if !bcd_element_still_active(&before, issue_id) {
            return Ok(format!(
                "'{element}' is no longer active in {{current}} - nothing to change."
            ));
        }

        // Export the current BCD store before mutating `{current}`: UEFI BCD
        // lives on the EFI System Partition and is not covered by VSS.
        let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let (_folder, backup_path) = RegBackupManager::with_dir(self.backup_dir.clone())
            .reserve_file_path(&format!("bcd_{stamp}_{element}"), "bak")
            .map_err(|e| {
                format!(
                    "Aborted: BCD backup folder could not be prepared ({e}). Nothing was changed."
                )
            })?;
        let backup_arg = backup_path.to_string_lossy().into_owned();
        let export_out = self
            .runner
            .run(
                "bcdedit.exe",
                &["/export", &backup_arg],
                Duration::from_secs(15),
            )
            .await?;
        if !export_out.success {
            return Err(format!(
                "Aborted: bcdedit /export failed (exit code {:?}): {}. Nothing was changed.",
                export_out.exit_code,
                [export_out.stderr.trim(), export_out.stdout.trim()]
                    .join(" ")
                    .trim()
            ));
        }

        // `testsigning` and `nointegritychecks` are part of the default
        // BitLocker BCD validation profile (PCR 11). Suspend BitLocker for one
        // reboot if active so the user is not locked into BitLocker Recovery.
        let bitlocker = if matches!(issue_id, BCD_TEST_SIGNING_ID | BCD_NO_INTEGRITY_CHECKS_ID) {
            suspend_bitlocker_for_bcd_change(
                &*self.runner,
                &self.windows_root,
                &format!("removing '{element}'"),
            )
            .await?
        } else {
            BitLockerSuspension::none()
        };

        let bcd_result: Result<(), String> = async {
            let out = self
                .runner
                .run(
                    "bcdedit.exe",
                    &["/deletevalue", "{current}", element],
                    Duration::from_secs(15),
                )
                .await?;
            if !out.success {
                return Err(format!(
                    "bcdedit /deletevalue {{current}} {element} failed (exit code {:?}): {}",
                    out.exit_code,
                    [out.stderr.trim(), out.stdout.trim()].join(" ").trim()
                ));
            }
            Ok(())
        }
        .await;

        if let Err(err) = bcd_result {
            return Err(bitlocker.rollback_on_error(&*self.runner, err).await);
        }

        // `bcdedit` already succeeded, so the BCD store may have been modified.
        // Never re-enable BitLocker protectors on verification read-back errors
        // or mismatches: re-arming PCR 11 after a BCD change risks triggering
        // the 48-digit BitLocker recovery screen on the next reboot.
        let after = match self.read_bcd_state().await {
            Ok(state) => state,
            Err(err) => return Err(bitlocker.keep_suspended_on_verify_error(err)),
        };
        if bcd_element_still_active(&after, issue_id) {
            return Err(bitlocker.keep_suspended_on_verify_error(format!(
                "bcdedit accepted the delete, but '{element}' is still active in {{current}}."
            )));
        }

        Ok(format!(
            "Removed '{element}' from the current boot entry ({{current}}). A BCD backup was saved to {}.{} Restart Windows for the change to take effect.",
            backup_path.display(),
            bitlocker.note
        ))
    }

    fn temp_profile_issue(&self, finding: &TempProfileFinding) -> Issue {
        let originals = finding.original_folders();
        let files_note = if originals.is_empty() {
            "Your personal files are still intact in your original user folder under C:\\Users\\ — they have NOT been deleted.".to_string()
        } else {
            format!(
                "Your personal files are still intact in {} — they have NOT been deleted.",
                originals.join(", ")
            )
        };
        let mut details = Vec::new();
        for (subkey, path) in &finding.bak_entries {
            details.push(format!(
                "{PROFILE_LIST_KEY}\\{subkey} -> {}",
                path.as_deref().unwrap_or("(no ProfileImagePath)")
            ));
        }
        for (subkey, path, state) in &finding.temp_entries {
            details.push(format!(
                "{PROFILE_LIST_KEY}\\{subkey} -> {} (State: {})",
                path.as_deref().unwrap_or("(no ProfileImagePath)"),
                state.map_or("unknown".to_string(), |s| format!("0x{s:x}"))
            ));
        }
        Issue::new(
            TEMP_PROFILE_ID,
            self.id(),
            "Windows signed in with a temporary user profile",
            "Tweaks & Policies",
            Severity::Critical,
            RiskScore::Low,
            format!(
                "Windows detected a temporary user profile or a '.bak' backup entry in ProfileList. {files_note} Do NOT save important new files onto the temporary Desktop or Documents folder, because Windows deletes temporary profiles on sign-out. WinMedic never modifies profile keys automatically so your data stays completely safe."
            ),
            details.join("\n"),
            "Restart Windows first, verify your files in C:\\Users, and back them up before making any ProfileList registry changes",
            vec![
                "By hand: Save any newly created files onto an external drive or a folder outside the temporary profile, then restart Windows normally (a transient profile lock often clears on reboot).".to_string(),
                format!(
                    "By hand: Open File Explorer and verify your personal files are still in {}.",
                    if originals.is_empty() {
                        r"C:\Users\<YourUsername>".to_string()
                    } else {
                        originals.join(", ")
                    }
                ),
                "By hand: If Windows still signs into a temporary profile after restarting, sign in with another administrator account (or Safe Mode), export HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList as a backup, remove the temporary SID key, rename the .bak key back to the SID, set State = 0 and RefCount = 0, then restart.".to_string(),
            ],
        )
        .with_advice_only()
    }

    /// Read one string value with full Unicode fidelity on Windows (falling
    /// back to `reg query` under `MockCommandRunner`).
    async fn read_string_value(
        &self,
        key: &str,
        name: &str,
    ) -> Result<Option<registry::RegValue>, String> {
        if let Some(res) = self.runner.registry_string_values(key) {
            let values = res?;
            return Ok(values
                .into_iter()
                .find(|v| v.name.eq_ignore_ascii_case(name)));
        }
        registry::query_value(&*self.runner, key, name).await
    }

    fn ifeo_issue(&self, tool: &str, raw_value: &str, missing_path: &std::path::Path) -> Issue {
        let key = ifeo_key(tool);
        let severity = if tool.eq_ignore_ascii_case("explorer.exe") {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!("Back up Debugger of {key} to the registry backups"));
        }
        steps.push(format!("reg delete \"{key}\" /v Debugger /f"));
        steps.push("Read Debugger back and confirm it is gone".to_string());
        Issue::new(
            ifeo_issue_id(tool),
            self.id(),
            format!("Orphaned IFEO debugger blocks '{tool}'"),
            "Tweaks & Policies",
            severity,
            RiskScore::Medium,
            format!(
                "Image File Execution Options redirects '{tool}' to '{}', which no longer exists on this PC. Whenever you try to launch '{tool}', Windows fails to start it. Leftover tool replacements or malware leave this behind.",
                missing_path.display()
            ),
            format!("{key}\\Debugger = {raw_value}\nMissing target: {}", missing_path.display()),
            format!("Back up and remove the orphaned Debugger value for '{tool}'"),
            steps,
        )
        .with_benefit(RepairBenefit::WindowsParts)
    }

    async fn fix_ifeo(&self, issue_id: &str) -> Result<String, String> {
        let tool = ifeo_tool_for_issue(issue_id)
            .ok_or_else(|| format!("Unknown IFEO issue id: {issue_id}"))?;
        let key = ifeo_key(tool);
        let Some(current) = self.read_string_value(&key, "Debugger").await? else {
            return Ok(format!(
                "The IFEO Debugger value for '{tool}' is already gone - nothing to change."
            ));
        };
        if orphaned_debugger_target(&current.data, &self.windows_root, &*self.drive_type).is_none()
        {
            return Err(format!(
                "The IFEO Debugger for '{tool}' ('{}') now points to an existing or non-local target. Nothing was changed.",
                current.data
            ));
        }

        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_value_with(
                    &*self.runner,
                    &key,
                    "Debugger",
                    &format!("Before removing orphaned IFEO Debugger for '{tool}'"),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of {key}\\Debugger failed ({e}). Nothing was changed."
                    )
                })?;
        }

        let out = self
            .runner
            .run(
                "reg.exe",
                &["delete", &key, "/v", "Debugger", "/f"],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not delete {key}\\Debugger: {}",
                out.stderr.trim()
            ));
        }

        if self.read_string_value(&key, "Debugger").await?.is_some() {
            return Err(format!(
                "{key}\\Debugger was deleted but is still present - something re-applies it."
            ));
        }
        Ok(format!(
            "Removed orphaned IFEO Debugger value for '{tool}'.{}",
            if self.config.auto_backup_registry {
                " A registry backup was taken first."
            } else {
                ""
            }
        ))
    }

    fn winlogon_shell_issue(&self, raw_value: &str) -> Issue {
        let target_missing =
            is_winlogon_shell_missing_target(raw_value, &self.windows_root, &*self.drive_type);
        let severity = if target_missing {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!(
                "Back up Shell of {WINLOGON_KEY} to the registry backups"
            ));
        }
        steps.push(format!(
            "reg add \"{WINLOGON_KEY}\" /v Shell /t REG_SZ /d explorer.exe /f"
        ));
        steps.push("Read Winlogon\\Shell back and confirm it is explorer.exe".to_string());
        steps.push("Sign out or restart Windows".to_string());
        let mut issue = Issue::new(
            WINLOGON_SHELL_ID,
            self.id(),
            "Windows desktop shell (Winlogon\\Shell) is modified",
            "Tweaks & Policies",
            severity,
            RiskScore::High,
            if target_missing {
                format!(
                    "Winlogon\\Shell is set to '{}' instead of 'explorer.exe', and that target is missing or empty. Without explorer.exe, signing in leaves a blank screen with no taskbar or desktop.",
                    raw_value.trim()
                )
            } else {
                format!(
                    "Winlogon\\Shell is set to '{}' instead of Windows' default 'explorer.exe'. Shell hijackers and broken tweaks change this key; leave unticked if you intentionally run a custom desktop shell.",
                    raw_value.trim()
                )
            },
            format!("{WINLOGON_KEY}\\Shell = {raw_value}"),
            "Restore Winlogon\\Shell to explorer.exe after backing up the current value and restart Windows",
            steps,
        )
        .with_requires_reboot(true)
        .with_benefit(RepairBenefit::WindowsParts);
        issue.is_selected = false;
        issue
    }

    async fn fix_winlogon_shell(&self) -> Result<String, String> {
        let Some(current) = self.read_string_value(WINLOGON_KEY, "Shell").await? else {
            return Ok(
                "Winlogon\\Shell is not overridden (Windows defaults to explorer.exe) - nothing to change."
                    .to_string(),
            );
        };
        if is_default_winlogon_shell(&current.data, &self.windows_root) {
            return Ok(
                "Winlogon\\Shell already points to explorer.exe - nothing to change.".to_string(),
            );
        }

        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_value_with(
                    &*self.runner,
                    WINLOGON_KEY,
                    "Shell",
                    "Before restoring Winlogon\\Shell to explorer.exe",
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of {WINLOGON_KEY}\\Shell failed ({e}). Nothing was changed."
                    )
                })?;
        }

        let out = self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    WINLOGON_KEY,
                    "/v",
                    "Shell",
                    "/t",
                    "REG_SZ",
                    "/d",
                    "explorer.exe",
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "Could not restore {WINLOGON_KEY}\\Shell (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }

        match self.read_string_value(WINLOGON_KEY, "Shell").await? {
            Some(after) if is_default_winlogon_shell(&after.data, &self.windows_root) => {
                Ok(format!(
                    "Restored Winlogon\\Shell to explorer.exe. Restart Windows for the change to take effect.{}",
                    if self.config.auto_backup_registry {
                        " Its old value is in the registry backups."
                    } else {
                        ""
                    }
                ))
            }
            other => Err(format!(
                "{WINLOGON_KEY}\\Shell was set to explorer.exe but reads {}.",
                other.map_or("nothing".to_string(), |v| format!("'{}'", v.data))
            )),
        }
    }

    fn tls12_disabled_issue(&self, state: &Tls12DisabledState) -> Issue {
        let mut steps = Vec::new();
        if self.config.auto_backup_registry {
            steps.push(format!(
                "Back up {TLS12_CLIENT_KEY} to the registry backups"
            ));
        }
        if state.enabled_zero {
            steps.push(format!(
                "reg add \"{TLS12_CLIENT_KEY}\" /v Enabled /t REG_DWORD /d 1 /f"
            ));
        }
        if state.disabled_by_default {
            steps.push(format!(
                "reg add \"{TLS12_CLIENT_KEY}\" /v DisabledByDefault /t REG_DWORD /d 0 /f"
            ));
        }
        steps.push("Read SCHANNEL TLS 1.2 Client values back".to_string());
        steps.push("Restart Windows".to_string());

        let mut issue = Issue::new(
            TLS12_DISABLED_ID,
            self.id(),
            "TLS 1.2 client protocol is disabled in SCHANNEL",
            "Tweaks & Policies",
            Severity::Critical,
            RiskScore::High,
            "Windows SCHANNEL disables outgoing TLS 1.2 connections. Modern HTTPS websites, Windows Update, Microsoft Store, and app updaters require TLS 1.2 and fail with connection or handshake errors when it is switched off.",
            state.evidence_lines().join("\n"),
            "Back up the SCHANNEL TLS 1.2 Client key, re-enable TLS 1.2, and restart Windows",
            steps,
        )
        .with_requires_reboot(true)
        .with_benefit(RepairBenefit::Internet);
        issue.is_selected = false;
        issue
    }

    async fn fix_tls12_client(&self) -> Result<String, String> {
        let before_keys = registry::query(&*self.runner, TLS12_CLIENT_KEY, false)
            .await?
            .unwrap_or_default();
        let state = tls12_client_state(&before_keys);
        if !state.is_disabled() {
            return Ok("TLS 1.2 client is already enabled - nothing to change.".to_string());
        }

        if self.config.auto_backup_registry {
            RegBackupManager::with_dir(self.backup_dir.clone())
                .export_key_with(
                    &*self.runner,
                    TLS12_CLIENT_KEY,
                    "Before re-enabling SCHANNEL TLS 1.2 Client",
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: the registry backup of '{TLS12_CLIENT_KEY}' failed ({e}). Nothing was changed."
                    )
                })?;
        }

        if state.enabled_zero {
            let out = self
                .runner
                .run(
                    "reg.exe",
                    &[
                        "add",
                        TLS12_CLIENT_KEY,
                        "/v",
                        "Enabled",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "1",
                        "/f",
                    ],
                    Duration::from_secs(10),
                )
                .await?;
            if !out.success {
                return Err(format!(
                    "Could not set {TLS12_CLIENT_KEY}\\Enabled to 1: {}",
                    out.stderr.trim()
                ));
            }
        }
        if state.disabled_by_default {
            let out = self
                .runner
                .run(
                    "reg.exe",
                    &[
                        "add",
                        TLS12_CLIENT_KEY,
                        "/v",
                        "DisabledByDefault",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "0",
                        "/f",
                    ],
                    Duration::from_secs(10),
                )
                .await?;
            if !out.success {
                return Err(format!(
                    "Could not set {TLS12_CLIENT_KEY}\\DisabledByDefault to 0: {}",
                    out.stderr.trim()
                ));
            }
        }

        let after_keys = registry::query(&*self.runner, TLS12_CLIENT_KEY, false)
            .await?
            .unwrap_or_default();
        let after = tls12_client_state(&after_keys);
        if after.is_disabled() {
            return Err(format!(
                "TLS 1.2 client settings were updated but are still disabled: {}",
                after.evidence_lines().join(", ")
            ));
        }

        Ok(format!(
            "Re-enabled TLS 1.2 client in SCHANNEL. Restart Windows for the change to take effect.{}",
            if self.config.auto_backup_registry {
                " A registry backup was taken first."
            } else {
                ""
            }
        ))
    }

    fn broad_defender_exclusions_issue(&self, broad: &BroadDefenderExclusions) -> Issue {
        let mut details = Vec::new();
        if !broad.paths.is_empty() {
            details.push(format!("Excluded paths: {}", broad.paths.join(", ")));
        }
        if !broad.extensions.is_empty() {
            details.push(format!(
                "Excluded extensions: {}",
                broad.extensions.join(", ")
            ));
        }
        Issue::new(
            DEFENDER_BROAD_EXCLUSIONS_ID,
            self.id(),
            "Microsoft Defender has overly broad exclusions",
            "Tweaks & Policies",
            Severity::Warning,
            RiskScore::Low,
            "Microsoft Defender is configured to skip scanning entire drives, core Windows folders, or high-risk executable/script file types. Malware and unsafe tweak tools add broad exclusions to hide from antivirus protection. Review these entries carefully and remove any you did not intentionally add.",
            details.join("\n"),
            "Review and remove overly broad exclusions in Windows Security -> Virus & threat protection -> Manage settings -> Exclusions",
            vec![
                "By hand: Open Windows Security -> Virus & threat protection -> Manage settings -> Exclusions -> Add or remove exclusions.".to_string(),
                "By hand: Remove whole-drive, system-folder (Windows/Users/ProgramData), or global executable extension exclusions unless strictly required.".to_string(),
                "By hand: Run a Microsoft Defender Full Scan if you did not add these exclusions yourself.".to_string(),
            ],
        )
        .with_advice_only()
    }

    async fn query_wireless_hardware(&self) -> Result<WirelessHardware, String> {
        let out = self
            .runner
            .query_powershell(WIRELESS_HARDWARE_SCRIPT, Duration::from_secs(20))
            .await?;
        if !out.success {
            return Err(format!(
                "Wireless hardware query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        parse_wireless_hardware(&out.stdout)
    }

    /// Backs the hosts file up, then replaces it with the unblocked bytes. The
    /// result is read back and checked; if the check fails, the bytes read at
    /// the start are written back. The copy in the backup folder is for the
    /// user: it is never read back, so it needs no anchor.
    async fn fix_hosts(&self) -> Result<String, String> {
        let hosts_path = self.hosts_path.clone();
        let backup_dir = self.backup_dir.clone();
        tokio::task::spawn_blocking(move || fix_hosts_blocking(&hosts_path, &backup_dir))
            .await
            .map_err(|e| format!("Hosts repair task failed: {e}"))?
    }
}

/// Extract the uppercase drive letter (`"C:"`) from `windows_root`, defaulting
/// to `"C:"`.
pub(crate) fn system_drive_letter(windows_root: &std::path::Path) -> String {
    windows_root
        .to_string_lossy()
        .get(..2)
        .filter(|d| d.as_bytes()[0].is_ascii_alphabetic() && d.as_bytes()[1] == b':')
        .unwrap_or("C:")
        .to_ascii_uppercase()
}

/// Query whether BitLocker / Device Encryption protection is currently active
/// (`ProtectionStatus == 1`) on `drive` (e.g. `"C:"`).
pub(crate) async fn bitlocker_system_volume_protected(
    runner: &dyn CommandRunner,
    drive: &str,
) -> Option<bool> {
    let script = format!(
        "try {{ $v = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter \"DriveLetter='{}'\" -ErrorAction Stop; if ($null -eq $v) {{ 'OFF' }} elseif ([int]$v.ProtectionStatus -eq 1) {{ 'PROTECTED' }} else {{ 'OFF' }} }} catch {{ 'UNKNOWN' }}",
        drive
    );
    let out = runner
        .query_powershell(&script, Duration::from_secs(15))
        .await
        .ok()?;
    match out.stdout.trim() {
        "PROTECTED" => Some(true),
        "OFF" => Some(false),
        _ => None,
    }
}

/// Outcome of preparing BitLocker before modifying a PCR 11 BCD setting.
pub(crate) struct BitLockerSuspension {
    /// Informational suffix for the repair success message.
    pub note: String,
    /// System drive (e.g. `"C:"`) whose protectors were actually suspended via
    /// `manage-bde.exe -protectors -disable`, if any.
    pub suspended_drive: Option<String>,
}

impl BitLockerSuspension {
    pub(crate) fn none() -> Self {
        Self {
            note: String::new(),
            suspended_drive: None,
        }
    }

    /// Re-enable BitLocker protectors if this preparation actually suspended
    /// them, and annotate `err` with the rollback result.
    ///
    /// Call this ONLY when the mutating `bcdedit.exe` command itself failed
    /// (so the BCD store is unchanged). Never call it after `bcdedit.exe`
    /// already succeeded and only read-back verification failed: re-enabling
    /// protectors after a PCR-11 BCD change risks triggering the 48-digit
    /// BitLocker recovery screen on the next reboot.
    ///
    /// If BitLocker was not suspended, `err` is returned unchanged. If
    /// rollback fails, a prominent warning is appended with the exact
    /// `manage-bde -protectors -enable <drive>` command so BitLocker never
    /// stays silently suspended after a failed BCD repair.
    pub(crate) async fn rollback_on_error(
        &self,
        runner: &dyn CommandRunner,
        err: String,
    ) -> String {
        let Some(drive) = self.suspended_drive.as_deref() else {
            return err;
        };
        match runner
            .run(
                "manage-bde.exe",
                &["-protectors", "-enable", drive],
                Duration::from_secs(15),
            )
            .await
        {
            Ok(out) if out.success => {
                format!("{err} BitLocker protection on {drive} was re-enabled.")
            }
            Ok(out) => {
                let detail = [out.stderr.trim(), out.stdout.trim()]
                    .join(" ")
                    .trim()
                    .to_string();
                let reason = if detail.is_empty() {
                    format!("exit code {:?}", out.exit_code)
                } else {
                    format!("exit code {:?}: {detail}", out.exit_code)
                };
                format!(
                    "{err} WARNING: BitLocker protectors remain suspended on {drive} because re-enabling them failed ({reason}). Run `manage-bde -protectors -enable {drive}` from an elevated prompt to restore BitLocker protection."
                )
            }
            Err(resume_err) => format!(
                "{err} WARNING: BitLocker protectors remain suspended on {drive} because re-enabling them failed ({resume_err}). Run `manage-bde -protectors -enable {drive}` from an elevated prompt to restore BitLocker protection."
            ),
        }
    }

    /// Annotate a post-`bcdedit` verification error without re-enabling
    /// BitLocker protectors. Because `bcdedit.exe` already succeeded, leaving
    /// the one-reboot suspension (`-rc 1`) in place avoids a PCR-11 BitLocker
    /// recovery screen on the next reboot.
    pub(crate) fn keep_suspended_on_verify_error(&self, err: String) -> String {
        if let Some(drive) = self.suspended_drive.as_deref() {
            format!(
                "{err} BitLocker protection on {drive} remains suspended for one reboot because bcdedit already succeeded (re-enabling it after a BCD change can trigger BitLocker recovery)."
            )
        } else {
            format!("{err}{}", self.note)
        }
    }
}

/// Suspend BitLocker protection for one reboot before modifying a PCR 11
/// BCD boot setting (`testsigning`, `nointegritychecks`, `hypervisorlaunchtype`).
///
/// Returns a [`BitLockerSuspension`] (carrying the informational suffix and the
/// suspended drive letter for rollback on subsequent failure) when safe to
/// proceed, or `Err(...)` aborting the change when BitLocker is confirmed
/// active and `manage-bde` fails to suspend protectors.
pub(crate) async fn suspend_bitlocker_for_bcd_change(
    runner: &dyn CommandRunner,
    windows_root: &std::path::Path,
    action_description: &str,
) -> Result<BitLockerSuspension, String> {
    let sys_drive = system_drive_letter(windows_root);
    match bitlocker_system_volume_protected(runner, &sys_drive).await {
        Some(true) => {
            let suspend = runner
                .run(
                    "manage-bde.exe",
                    &["-protectors", "-disable", &sys_drive, "-rc", "1"],
                    Duration::from_secs(15),
                )
                .await
                .map_err(|e| {
                    format!(
                        "Aborted: BitLocker protection is active on {sys_drive} and could not be suspended for one reboot ({e}). Suspend BitLocker or have your 48-digit recovery key ready before {action_description}. Nothing was changed."
                    )
                })?;
            if !suspend.success {
                return Err(format!(
                    "Aborted: BitLocker protection is active on {sys_drive} and could not be suspended for one reboot (exit code {:?}): {}. Suspend BitLocker or have your 48-digit recovery key ready before {action_description}. Nothing was changed.",
                    suspend.exit_code,
                    [suspend.stderr.trim(), suspend.stdout.trim()]
                        .join(" ")
                        .trim()
                ));
            }
            Ok(BitLockerSuspension {
                note: format!(
                    " BitLocker protection on {sys_drive} was suspended for one reboot."
                ),
                suspended_drive: Some(sys_drive),
            })
        }
        Some(false) => Ok(BitLockerSuspension::none()),
        None => Ok(BitLockerSuspension {
            note: " Note: BitLocker status could not be verified — if BitLocker or Device Encryption is active, keep your 48-digit recovery key handy before restarting."
                .to_string(),
            suspended_drive: None,
        }),
    }
}

fn fix_hosts_blocking(
    hosts_path: &std::path::Path,
    backup_dir: &std::path::Path,
) -> Result<String, String> {
    let original = std::fs::read(hosts_path).map_err(|e| {
        format!(
            "Could not read {} ({e}). Nothing was changed.",
            hosts_path.display()
        )
    })?;
    let blocks = hosts_blocks(&String::from_utf8_lossy(&original));
    if blocks.is_empty() {
        return Ok("The hosts file no longer blocks any Windows endpoint.".to_string());
    }

    let name = format!("hosts_{}.bak", chrono::Local::now().format("%Y%m%d_%H%M%S"));
    let backup = RegBackupManager::with_dir(backup_dir.to_path_buf())
        .save_copy(&name, &original)
        .map_err(|e| {
            format!("Aborted: the hosts file could not be backed up ({e}). Nothing was changed.")
        })?;

    let fixed = unblock_hosts(&original);
    if let Err(e) = replace_file(hosts_path, &fixed) {
        return Err(format!(
            "Could not write {} ({e}); the hosts file was not changed. Antivirus software often protects it. The backup is {}.",
            hosts_path.display(),
            backup.display()
        ));
    }

    // The hosts file has been replaced: it must be exactly what was written and must block nothing.
    let problem = match std::fs::read(hosts_path) {
        Err(e) => format!("The new hosts file could not be read back ({e})"),
        Ok(after) if after != fixed => "The new hosts file is not what was written".to_string(),
        Ok(after) if !hosts_blocks(&String::from_utf8_lossy(&after)).is_empty() => {
            "The hosts file was written but still blocks Windows endpoints".to_string()
        }
        Ok(_) => {
            let unblocked: Vec<String> = blocks.into_iter().flat_map(|b| b.hosts).collect();
            return Ok(format!(
                "Unblocked {} in the hosts file; the old file is saved as {}.",
                unblocked.join(", "),
                backup.display()
            ));
        }
    };
    Err(match replace_file(hosts_path, &original) {
        Ok(()) => format!(
            "{problem}, so the backup was copied back and the hosts file is as it was. The backup is {}.",
            backup.display()
        ),
        Err(e) => format!(
            "{problem}, and the backup could not be copied back ({e}). The hosts file has the new content; the original is in {}.",
            backup.display()
        ),
    })
}

#[async_trait::async_trait]
impl DiagnosticModule for TweaksModule {
    fn id(&self) -> &'static str {
        "tweaks"
    }

    fn name(&self) -> &'static str {
        "Tweaks & Policies"
    }

    fn description(&self) -> &'static str {
        "Finds what tweak and debloat tools leave behind: disabled core services and system devices, services kept in shared processes, update, Store and Defender policies, UAC and local Group Policy health, orphaned antivirus registrations, and hosts entries that block Windows"
    }

    fn icon(&self) -> &'static str {
        "[TWK]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();

        // 1. Services
        send_progress(
            &progress_tx,
            self.id(),
            10,
            "Checking core Windows services...",
            Some("Reading the start type of every service Windows depends on (sc qc)..."),
        )
        .await;
        let mut disabled = 0usize;
        let mut total_services = CORE_SERVICES.len();
        let mut unreadable_services = 0usize;
        for svc in CORE_SERVICES {
            match service::start_type(&*self.runner, svc.name).await {
                Ok(Some(SERVICE_DISABLED)) => {
                    disabled += 1;
                    issues.push(self.service_issue(svc));
                }
                Ok(_) => {}
                Err(_) => {
                    unreadable_services += 1;
                }
            }
        }
        let mut disabled_conditional = Vec::new();
        for cond in CONDITIONAL_SERVICES {
            match service::start_type(&*self.runner, cond.service.name).await {
                Ok(Some(SERVICE_DISABLED)) => disabled_conditional.push(cond),
                Ok(_) => {}
                Err(_) => {
                    unreadable_services += 1;
                }
            }
        }
        if !disabled_conditional.is_empty() {
            match self.query_wireless_hardware().await {
                Ok(hw) => {
                    let mut hw_gap = false;
                    for cond in disabled_conditional {
                        match cond.hardware {
                            HardwareRequirement::PhysicalWlan => {
                                if !hw.wlan_ok {
                                    hw_gap = true;
                                } else if hw.has_wlan {
                                    total_services += 1;
                                    disabled += 1;
                                    issues.push(self.service_issue(&cond.service));
                                }
                            }
                            HardwareRequirement::PhysicalBluetooth => {
                                if !hw.bt_ok {
                                    hw_gap = true;
                                } else if hw.has_bluetooth {
                                    total_services += 1;
                                    disabled += 1;
                                    issues.push(self.service_issue(&cond.service));
                                }
                            }
                        }
                    }
                    if hw_gap {
                        self.not_checked.push(CONDITIONAL_SERVICES_NOT_CHECKED);
                    }
                }
                Err(_) => {
                    self.not_checked.push(CONDITIONAL_SERVICES_NOT_CHECKED);
                }
            }
        }
        if unreadable_services > 0 {
            self.not_checked.push(CORE_SERVICES_NOT_CHECKED);
        }
        let services_summary = if unreadable_services > 0 {
            format!(
                "{} of {} core services disabled ({} could not be checked).",
                disabled, total_services, unreadable_services
            )
        } else {
            format!("{} of {} core services disabled.", disabled, total_services)
        };
        send_progress(
            &progress_tx,
            self.id(),
            35,
            "Core services checked",
            Some(&services_summary),
        )
        .await;

        // 2. Windows system devices
        send_progress(
            &progress_tx,
            self.id(),
            40,
            "Checking Windows system devices...",
            Some("Device Manager's problem codes (SetupAPI, CfgMgr32)"),
        )
        .await;
        match self.runner.connected_devices().await {
            Ok(devices) => {
                send_progress(
                    &progress_tx,
                    self.id(),
                    43,
                    "Following stopped services to their devices and drivers...",
                    Some("sc query, sc qc: services that stopped with an error and what they depend on"),
                )
                .await;
                let failing = match service_chain::failing(&*self.runner, &devices).await {
                    Ok(failing) => failing,
                    Err(e) => {
                        self.not_checked.push(SERVICE_CHAINS_NOT_CHECKED);
                        send_progress(
                            &progress_tx,
                            self.id(),
                            44,
                            "Service chains not checked",
                            Some(&e),
                        )
                        .await;
                        service_chain::Failing::default()
                    }
                };
                let found = self.device_findings(&devices, &failing.chains);
                send_progress(
                    &progress_tx,
                    self.id(),
                    45,
                    "Windows system devices checked",
                    Some(&format!(
                        "{} finding(s) about devices, {} service chain(s) to a device with a problem, {} to a driver that is switched off.",
                        found.len(),
                        failing.chains.len(),
                        failing.drivers_off.len()
                    )),
                )
                .await;
                issues.extend(found);
                issues.extend(self.driver_off_findings(&failing.drivers_off));
            }
            Err(e) => {
                self.not_checked.push(SYSTEM_DEVICES_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    45,
                    "System devices not checked",
                    Some(&e),
                )
                .await;
            }
        }
        match self.split_threshold().await {
            Ok(Some(kb)) => {
                let ram = (self.ram)();
                if keeps_services_grouped(kb, ram) {
                    issues.push(self.split_threshold_issue(kb, ram));
                }
            }
            // Not set: Windows uses its own.
            Ok(None) => {}
            Err(e) => {
                self.not_checked.push(SERVICE_GROUPING_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    47,
                    "Service grouping not checked",
                    Some(&e),
                )
                .await;
            }
        }

        // 3. Policies
        send_progress(
            &progress_tx,
            self.id(),
            50,
            "Checking Windows Update and Store policies...",
            Some("reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\..."),
        )
        .await;
        // Only a PC both WMI and dsregcmd call standalone is judged: on a domain
        // or Entra ID member these policies are its administrators' to set, and
        // a PC whose membership could not be read may be one.
        let membership = self.part_of_domain().await;
        let entra = if membership == Some(false) {
            self.entra_joined().await
        } else {
            None
        };
        if membership != Some(false) || entra != Some(false) {
            let why = if membership == Some(true) {
                "This PC is joined to a domain, whose administrators set these policies on purpose."
            } else if entra == Some(true) {
                "This PC is joined to Entra ID, whose administrators set these policies on purpose."
            } else if membership.is_none() {
                self.not_checked.push(MEMBERSHIP_NOT_KNOWN);
                "WMI did not say whether this PC is joined to a domain, so its policies were not judged."
            } else {
                self.not_checked.push(MEMBERSHIP_NOT_KNOWN);
                "dsregcmd did not say whether this PC is joined to Entra ID, so its policies were not judged."
            };
            send_progress(
                &progress_tx,
                self.id(),
                70,
                "Policies left alone",
                Some(why),
            )
            .await;
        } else {
            let outcome = self.scan_policy_hits().await;
            for hit in outcome.hits {
                // Defender switched off by policy is only a fault
                // while nothing else protects the PC.
                // Set when Windows Security did not list the
                // antivirus products: Defender is off, and whether
                // anything else protects the PC is not known.
                let mut antivirus_unknown = false;
                if hit.id == DEFENDER_OFF {
                    match self.defender_status().await {
                        // Neither query answered (WMI or the Security
                        // Center service is down). That read as
                        // "protection off, no other antivirus" and
                        // raised "this PC is unprotected" with
                        // Defender or another product running.
                        Some(status) if status.realtime_failed && status.antivirus_failed => {
                            self.not_checked.push(DEFENDER_POLICY_NOT_CHECKED);
                            send_progress(
                                &progress_tx,
                                self.id(),
                                70,
                                "Defender policy not judged",
                                Some("A policy switches Defender off, but neither Defender nor Windows Security answered, so whether this PC is protected is not known."),
                            )
                            .await;
                            continue;
                        }
                        Some(status)
                            if !status.realtime_on && status.other_antivirus.is_empty() =>
                        {
                            antivirus_unknown = status.antivirus_failed;
                        }
                        Some(status) => {
                            let why = if status.realtime_on {
                                "its real-time protection runs anyway".to_string()
                            } else {
                                format!("{} protects this PC", status.other_antivirus.join(", "))
                            };
                            send_progress(
                                &progress_tx,
                                self.id(),
                                70,
                                "Defender policy left alone",
                                Some(&format!("A policy switches Defender off, but {why}.")),
                            )
                            .await;
                            continue;
                        }
                        None => {
                            self.not_checked.push(DEFENDER_POLICY_NOT_CHECKED);
                            send_progress(
                                &progress_tx,
                                self.id(),
                                70,
                                "Defender policy not judged",
                                Some("A policy switches Defender off, but the Defender status check could not be run."),
                            )
                            .await;
                            continue;
                        }
                    }
                }
                let evidence = hit
                    .values
                    .iter()
                    .map(|(key, name)| format!("{key}\\{name}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let (severity, description) = if antivirus_unknown {
                    (
                        Severity::Warning,
                        "A policy switches Microsoft Defender's protection off. Windows Security did not answer, so whether another antivirus protects this PC is not known. Debloat tools set this policy.",
                    )
                } else {
                    (hit.severity, hit.description)
                };
                let mut steps = Vec::new();
                if self.config.auto_backup_registry {
                    let mut keys: Vec<&str> = hit.values.iter().map(|(key, _)| *key).collect();
                    keys.sort_unstable();
                    keys.dedup();
                    for key in keys {
                        steps.push(format!("Back up {key} to the registry backups"));
                    }
                }
                if hit.id == POLICY_DISABLE_REGEDIT_ID {
                    steps.extend(hit.values.iter().map(|(key, name)| {
                        format!(
                            "Delete {key}\\{name} via the Windows Registry API (bypasses reg.exe lock)"
                        )
                    }));
                } else {
                    steps.extend(
                        hit.values
                            .iter()
                            .map(|(key, name)| format!("reg delete \"{key}\" /v {name} /f")),
                    );
                }
                if hit.id == DEFENDER_OFF {
                    steps.push(format!("gpupdate {}", POLICY_REFRESH_ARGS.join(" ")));
                    steps.push("Check that Defender's real-time protection is on".to_string());
                }
                let recommended_fix = if self.config.auto_backup_registry {
                    "Remove the policy values after a registry backup"
                } else {
                    "Remove the policy values"
                };
                let mut issue = Issue::new(
                    hit.id,
                    self.id(),
                    hit.title,
                    "Tweaks & Policies",
                    severity,
                    RiskScore::Medium,
                    format!(
                        "{description} If this PC belongs to an organisation, ask its IT before changing it."
                    ),
                    evidence,
                    recommended_fix,
                    steps,
                );
                if let Some(benefit) = policy_benefit(hit.id) {
                    issue = issue.with_benefit(benefit);
                }
                issue.is_selected = false;
                issues.push(issue);
            }
            if let Some(e) = outcome.error {
                self.not_checked.push(POLICIES_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    70,
                    "Policies not checked",
                    Some(&e),
                )
                .await;
            }
        }

        // 4. Broad Microsoft Defender exclusions (advice-only warning)
        send_progress(
            &progress_tx,
            self.id(),
            74,
            "Checking Microsoft Defender exclusions...",
            Some("Inspecting Defender exclusions for whole-drive or executable-wide rules"),
        )
        .await;
        let mut combined_exclusions = DefenderExclusions::default();
        let mp_exclusions = match self
            .runner
            .query_powershell(DEFENDER_EXCLUSIONS_SCRIPT, Duration::from_secs(20))
            .await
        {
            Ok(out) if out.success => parse_defender_exclusions_json(&out.stdout),
            Ok(out) => Err(format!(
                "Defender exclusions query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            )),
            Err(e) => Err(e),
        };
        if let Ok(mp) = &mp_exclusions {
            combined_exclusions.paths.extend(mp.paths.iter().cloned());
            combined_exclusions
                .extensions
                .extend(mp.extensions.iter().cloned());
        }
        if let Ok(Some(pol_excl)) = registry::query(
            &*self.runner,
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
            true,
        )
        .await
        {
            let pol = policy_defender_exclusions(&pol_excl);
            combined_exclusions.paths.extend(pol.paths);
            combined_exclusions.extensions.extend(pol.extensions);
        }
        let broad_exclusions = broad_defender_exclusions(&combined_exclusions);
        if !broad_exclusions.is_empty() {
            issues.push(self.broad_defender_exclusions_issue(&broad_exclusions));
        } else if mp_exclusions.is_err() {
            self.not_checked.push(DEFENDER_EXCLUSIONS_NOT_CHECKED);
        }

        // 5. BCD / msconfig boot traps
        send_progress(
            &progress_tx,
            self.id(),
            78,
            "Checking boot configuration (BCD / msconfig)...",
            Some("Reading {current} boot elements via WMI BcdStore"),
        )
        .await;
        match self.read_bcd_state().await {
            Ok(bcd) => {
                for hit in bcd_hits(&bcd) {
                    issues.push(self.bcd_issue(&hit));
                }
            }
            Err(e) => {
                self.not_checked.push(BCD_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    79,
                    "Boot configuration not checked",
                    Some(&e),
                )
                .await;
            }
        }

        // 6. Temporary user profile (.bak bug)
        send_progress(
            &progress_tx,
            self.id(),
            82,
            "Checking user profiles (ProfileList)...",
            Some("Checking for temporary profiles or .bak profile keys"),
        )
        .await;
        match registry::query(&*self.runner, PROFILE_LIST_KEY, true).await {
            Ok(Some(keys)) => {
                if let Some(finding) = find_temp_profile(&keys) {
                    issues.push(self.temp_profile_issue(&finding));
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.not_checked.push(PROFILES_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    83,
                    "User profiles not checked",
                    Some(&e),
                )
                .await;
            }
        }

        // 7. Orphaned IFEO debuggers & broken Winlogon\Shell
        send_progress(
            &progress_tx,
            self.id(),
            86,
            "Checking shell and core tool locks (IFEO / Winlogon)...",
            Some("Checking Image File Execution Options and Winlogon\\Shell"),
        )
        .await;
        let mut shell_tools_error = false;
        for tool in IFEO_CORE_TOOLS {
            let key = ifeo_key(tool);
            match self.read_string_value(&key, "Debugger").await {
                Ok(Some(val)) => {
                    if let Some(missing) =
                        orphaned_debugger_target(&val.data, &self.windows_root, &*self.drive_type)
                    {
                        issues.push(self.ifeo_issue(tool, &val.data, &missing));
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    shell_tools_error = true;
                }
            }
        }
        match self.read_string_value(WINLOGON_KEY, "Shell").await {
            Ok(Some(val)) => {
                if !is_default_winlogon_shell(&val.data, &self.windows_root) {
                    issues.push(self.winlogon_shell_issue(&val.data));
                }
            }
            Ok(None) => {}
            Err(_) => {
                shell_tools_error = true;
            }
        }
        if shell_tools_error {
            self.not_checked.push(SHELL_TOOLS_NOT_CHECKED);
        }

        // 8. TLS 1.2 Client disabled in SCHANNEL
        send_progress(
            &progress_tx,
            self.id(),
            90,
            "Checking SCHANNEL TLS 1.2 client settings...",
            Some("Reading SCHANNEL\\Protocols\\TLS 1.2\\Client"),
        )
        .await;
        match registry::query(&*self.runner, TLS12_CLIENT_KEY, false).await {
            Ok(Some(keys)) => {
                let state = tls12_client_state(&keys);
                if state.is_disabled() {
                    issues.push(self.tls12_disabled_issue(&state));
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.not_checked.push(TLS_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    91,
                    "TLS 1.2 settings not checked",
                    Some(&e),
                )
                .await;
            }
        }

        // 9. Windows traps & core environment (MSI lock, System PATH, file assoc/Winlogon/AppInit, Hypervisor BCD)
        send_progress(
            &progress_tx,
            self.id(),
            92,
            "Checking Windows installer lock, System PATH, file associations, and hypervisor BCD...",
            Some("Checking Installer\\InProgress, System Path, .lnk/exefile/Userinit/AppInit_DLLs, and hypervisorlaunchtype"),
        )
        .await;
        issues.extend(installer_lock::scan(&*self.runner, &self.config, &self.not_checked).await);
        issues.extend(
            path_env::scan(
                &*self.runner,
                &self.config,
                &self.windows_root,
                &self.not_checked,
            )
            .await,
        );
        issues.extend(
            file_assoc_logon::scan(
                &*self.runner,
                &self.config,
                &self.windows_root,
                &*self.drive_type,
                &self.not_checked,
            )
            .await,
        );
        issues.extend(
            bcd_hypervisor::scan(
                &*self.runner,
                &self.config,
                &self.backup_dir,
                &self.not_checked,
            )
            .await,
        );

        // 10. Security diagnostics (Firewall profiles/outbound, Secure Boot 2026 CA, HVCI blockers, critical folder ACLs)
        send_progress(
            &progress_tx,
            self.id(),
            95,
            "Checking Windows Firewall, Secure Boot 2026 CA, HVCI blockers, and system folder permissions...",
            Some("Checking Defender Firewall profiles, Secure Boot CA rollover, CodeIntegrity HVCI driver blocks, and critical folder ACLs"),
        )
        .await;
        issues.extend(firewall::scan(&*self.runner, &self.config, &self.not_checked).await);
        issues.extend(secure_boot_ca::scan(&*self.runner, &self.not_checked).await);
        issues.extend(hvci_blockers::scan(&*self.runner, &self.not_checked).await);
        if let Some(inspector) = &self.acl_inspector {
            issues
                .extend(system_acls::scan(inspector, &self.windows_root, &self.not_checked).await);
        }
        let uac_pol_paths = self.uac_pol_paths();
        issues.extend(
            uac_pol::scan(
                &*self.runner,
                &self.config,
                &uac_pol_paths,
                &*self.drive_type,
                &self.uac_pol_seams,
                &self.not_checked,
            )
            .await,
        );

        // 11. hosts
        send_progress(
            &progress_tx,
            self.id(),
            97,
            "Checking the hosts file...",
            Some(&format!("Reading {}...", self.hosts_path.display())),
        )
        .await;
        let hosts_path = self.hosts_path.clone();
        let hosts_read = tokio::task::spawn_blocking(move || std::fs::read(&hosts_path))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|res| res);
        match hosts_read {
            Ok(bytes) => {
                let blocks = hosts_blocks(&String::from_utf8_lossy(&bytes));
                if !blocks.is_empty() {
                    let hosts: Vec<String> = blocks.iter().flat_map(|b| b.hosts.clone()).collect();
                    let mut issue = Issue::new(
                        "tweak_hosts_blocks_windows",
                        self.id(),
                        format!("The hosts file blocks {} Windows endpoint(s)", hosts.len()),
                        "Tweaks & Policies",
                        Severity::Warning,
                        RiskScore::Medium,
                        "Entries in the hosts file send addresses Windows needs to a dead end: updates, the Store, activation, sign-in, the 'No internet' probe or certificate revocation checks. Privacy lists add them alongside telemetry addresses, whose blocking breaks nothing and is left alone.",
                        format!(
                            "{}:\n{}",
                            self.hosts_path.display(),
                            blocks
                                .iter()
                                .map(|b| format!("{} {}", b.address, b.hosts.join(" ")))
                                .collect::<Vec<_>>()
                                .join("\n")
                        ),
                        "Comment out these entries after backing up the hosts file",
                        vec![
                            "Copy the hosts file to the WinMedic backup folder".to_string(),
                            format!("Comment out the entries for {}", hosts.join(", ")),
                            "ipconfig /flushdns".to_string(),
                        ],
                    )
                    .with_benefit(RepairBenefit::WindowsParts);
                    issue.is_selected = false;
                    issues.push(issue);
                }
            }
            Err(e) => {
                self.not_checked.push(HOSTS_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    85,
                    "The hosts file could not be read",
                    Some(&e.to_string()),
                )
                .await;
            }
        }

        send_progress(&progress_tx, self.id(), 100, "Tweak check complete", None).await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        if let Some(svc) = service_for_issue(issue_id) {
            return self.fix_service(svc).await;
        }
        if issue_id.starts_with("tweak_policy_") {
            return self.fix_policy(issue_id).await;
        }
        if issue_id.starts_with(BCD_ID_PREFIX) {
            return self.fix_bcd(issue_id).await;
        }
        if issue_id.starts_with(IFEO_ID_PREFIX) {
            return self.fix_ifeo(issue_id).await;
        }
        if issue_id == WINLOGON_SHELL_ID {
            return self.fix_winlogon_shell().await;
        }
        if issue_id == TLS12_DISABLED_ID {
            return self.fix_tls12_client().await;
        }
        if issue_id.starts_with(DEVICE_ID_PREFIX) || issue_id.starts_with(CHAIN_ID_PREFIX) {
            return self.fix_device(issue_id).await;
        }
        if issue_id == SPLIT_THRESHOLD_ID {
            return self.fix_split_threshold().await;
        }
        if issue_id == "tweak_hosts_blocks_windows" {
            let message = self.fix_hosts().await?;
            let _ = self
                .runner
                .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
                .await;
            return Ok(message);
        }
        if installer_lock::handles_issue(issue_id) {
            return installer_lock::fix(&*self.runner, &self.config, &self.backup_dir).await;
        }
        if path_env::handles_issue(issue_id) {
            return path_env::fix(
                &*self.runner,
                &self.config,
                &self.backup_dir,
                &self.windows_root,
            )
            .await;
        }
        if file_assoc_logon::handles_issue(issue_id) {
            return file_assoc_logon::fix(
                issue_id,
                &*self.runner,
                &self.config,
                &self.backup_dir,
                &self.windows_root,
                &*self.drive_type,
            )
            .await;
        }
        if bcd_hypervisor::handles_issue(issue_id) {
            return bcd_hypervisor::fix(
                &*self.runner,
                &self.config,
                &self.backup_dir,
                &self.windows_root,
            )
            .await;
        }
        if firewall::is_firewall_issue(issue_id) {
            return firewall::fix(&*self.runner, &self.config, &self.backup_dir, issue_id).await;
        }
        if system_acls::handles_issue(issue_id) {
            let Some(inspector) = &self.acl_inspector else {
                return Err(
                    "System folder ACL inspector is not configured for this tweaks module."
                        .to_string(),
                );
            };
            return system_acls::fix(
                issue_id,
                &*self.runner,
                &self.config,
                &self.backup_dir,
                &self.windows_root,
                inspector,
            )
            .await;
        }
        if uac_pol::handles_issue(issue_id) {
            let uac_pol_paths = self.uac_pol_paths();
            return uac_pol::fix(
                issue_id,
                &*self.runner,
                &self.config,
                &uac_pol_paths,
                &self.uac_pol_seams,
            )
            .await;
        }
        Err(format!("Unknown tweaks issue id: {issue_id}"))
    }
}

#[cfg(test)]
mod disable_regedit_tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// In-memory [`registry::DirectRegistry`] test double (zero host registry access).
    struct MockDirectRegistry {
        dwords: Mutex<HashMap<(String, String), u32>>,
        deleted: Mutex<Vec<(String, String)>>,
        reapply_on_delete: bool,
    }

    impl MockDirectRegistry {
        fn new(entries: &[(&str, &str, u32)]) -> Self {
            let mut map = HashMap::new();
            for &(k, n, v) in entries {
                map.insert((k.to_ascii_lowercase(), n.to_ascii_lowercase()), v);
            }
            Self {
                dwords: Mutex::new(map),
                deleted: Mutex::new(Vec::new()),
                reapply_on_delete: false,
            }
        }

        fn reapplying(entries: &[(&str, &str, u32)]) -> Self {
            Self {
                reapply_on_delete: true,
                ..Self::new(entries)
            }
        }

        fn deleted(&self) -> Vec<(String, String)> {
            self.deleted.lock().unwrap().clone()
        }
    }

    impl registry::DirectRegistry for MockDirectRegistry {
        fn read_dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
            Ok(self
                .dwords
                .lock()
                .unwrap()
                .get(&(key.to_ascii_lowercase(), name.to_ascii_lowercase()))
                .copied())
        }

        fn delete_value(&self, key: &str, name: &str) -> Result<bool, String> {
            self.deleted
                .lock()
                .unwrap()
                .push((key.to_string(), name.to_string()));
            if self.reapply_on_delete {
                return Ok(true);
            }
            Ok(self
                .dwords
                .lock()
                .unwrap()
                .remove(&(key.to_ascii_lowercase(), name.to_ascii_lowercase()))
                .is_some())
        }
    }

    fn build_preg_dword(subkey: &str, value_name: &str, data: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PReg");
        out.extend_from_slice(&1u32.to_le_bytes());
        let push_u16 = |buf: &mut Vec<u8>, s: &str| {
            for u in s.encode_utf16() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        };
        let push_sz = |buf: &mut Vec<u8>, s: &str| {
            push_u16(buf, s);
            buf.extend_from_slice(&0u16.to_le_bytes());
        };
        let bytes = data.to_le_bytes();
        push_u16(&mut out, "[");
        push_sz(&mut out, subkey);
        push_u16(&mut out, ";");
        push_sz(&mut out, value_name);
        push_u16(&mut out, ";");
        out.extend_from_slice(&4u32.to_le_bytes());
        push_u16(&mut out, ";");
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        push_u16(&mut out, ";");
        out.extend_from_slice(&bytes);
        push_u16(&mut out, "]");
        out
    }

    #[tokio::test]
    async fn scan_detects_disable_regedit_and_marks_blocked_checks_unchecked_when_reg_exe_disabled()
    {
        for blocked_err in [
            "ERROR: Registry editing has been disabled by your administrator.",
            "FEHLER: Das Bearbeiten der Registrierung wurde durch den Administrator deaktiviert.",
        ] {
            let dir = TempDir::new("disable_regedit_scan");
            let hosts = dir.path().join("hosts");
            std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
            let pol = dir.path().join("Registry.pol");

            let mock = MockCommandRunner::new();
            // Standalone PC
            mock.add_response("PartOfDomain", CmdOutput::ok("False\r\n"));
            mock.add_response(
                "dsregcmd.exe",
                CmdOutput::ok("AzureAdJoined : NO\r\nDomainJoined : NO\r\n"),
            );
            // Every reg.exe call fails with exit 1 + DisableRegistryTools error!
            mock.add_response("reg.exe", CmdOutput::with_output(1, "", blocked_err));
            // Keep non-reg checks clean/healthy
            mock.add_response(
                "sc.exe",
                CmdOutput::ok("        START_TYPE         : 3   DEMAND_START\r\n"),
            );
            mock.add_response(
                "BcdStore",
                CmdOutput::ok(r#"{"ok":true,"logical_cpus":8,"elements":[]}"#),
            );
            mock.add_response(
                "Get-MpPreference",
                CmdOutput::ok(r#"{"ok":true,"paths":[],"extensions":[]}"#),
            );
            mock.add_response("Get-NetFirewallProfile", CmdOutput::ok("[]"));
            mock.add_response("wevtutil.exe", CmdOutput::ok(""));

            let direct = Arc::new(MockDirectRegistry::new(&[(
                HKCU_SYSTEM_POLICY_KEY,
                "DisableRegistryTools",
                2,
            )]));

            let module = TweaksModule::with_paths(
                ModuleConfig::default(),
                Arc::new(mock),
                hosts,
                pol,
                dir.path().join("backups"),
            )
            .with_direct_registry(direct);

            let issues = module.scan(None).await.unwrap();
            let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
            assert!(
                ids.contains(&POLICY_DISABLE_REGEDIT_ID),
                "must detect DisableRegistryTools via Win32 even while reg.exe is blocked ({blocked_err}): {ids:?}"
            );
            assert!(
                !ids.contains(&file_assoc_logon::EXEFILE_OPEN_ID),
                "must NOT emit false-positive Critical exefile finding when reg.exe is blocked ({blocked_err}): {ids:?}"
            );
            let notes = module.not_checked();
            assert!(
                notes.iter().any(|n| n == POLICIES_NOT_CHECKED),
                "other reg.exe policies must be marked unchecked: {notes:?}"
            );
            assert!(
                notes
                    .iter()
                    .any(|n| n == file_assoc_logon::FILE_ASSOC_LOGON_NOT_CHECKED),
                "file_assoc_logon must be marked unchecked: {notes:?}"
            );
        }
    }

    #[tokio::test]
    async fn fix_disable_regedit_backs_up_and_deletes_via_direct_registry_without_reg_exe() {
        let dir = TempDir::new("disable_regedit_fix");
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "").unwrap();
        let backup_dir = dir.path().join("backups");

        // `reg.exe` fails every command with DisableRegistryTools error.
        let mock = MockCommandRunner::new();
        mock.add_response(
            "reg.exe",
            CmdOutput::with_output(
                1,
                "",
                "ERROR: Registry editing has been disabled by your administrator.",
            ),
        );

        let direct = Arc::new(MockDirectRegistry::new(&[
            (HKCU_SYSTEM_POLICY_KEY, "DisableRegistryTools", 1),
            (HKLM_SYSTEM_POLICY_KEY, "DisableRegistryTools", 2),
        ]));

        let module = TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::new(mock.clone()),
            hosts,
            dir.path().join("Machine.pol"),
            backup_dir.clone(),
        )
        .with_user_policy_path(dir.path().join("User.pol"))
        .with_direct_registry(direct.clone());

        let msg = module.fix(POLICY_DISABLE_REGEDIT_ID, None).await.unwrap();
        assert!(msg.contains("Removed 2 policy value(s)"), "{msg}");
        assert!(msg.contains("registry backup"), "{msg}");
        // Must NEVER invoke reg.exe at all!
        assert!(
            mock.executed().is_empty(),
            "direct DisableRegistryTools repair must not invoke reg.exe: {:?}",
            mock.executed()
        );
        // Both HKCU and HKLM values deleted via DirectRegistry.
        let deleted = direct.deleted();
        assert_eq!(deleted.len(), 2, "{deleted:?}");
        assert!(
            deleted
                .iter()
                .any(|(k, v)| k == HKCU_SYSTEM_POLICY_KEY && v == "DisableRegistryTools")
        );
        assert!(
            deleted
                .iter()
                .any(|(k, v)| k == HKLM_SYSTEM_POLICY_KEY && v == "DisableRegistryTools")
        );
        // Two UTF-16LE .reg backup files written safely into backup_dir without reg.exe export,
        // anchored so they appear in `list_backups()` and pass `restore_key_with()`.
        let reg_files: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "reg"))
            .collect();
        assert_eq!(reg_files.len(), 2, "expected 2 .reg backup files");
        for entry in reg_files {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert_eq!(&bytes[..2], b"\xFF\xFE", "backup must be UTF-16LE with BOM");
        }

        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let records = mgr.list_backups();
        assert_eq!(
            records.len(),
            2,
            "both DisableRegistryTools backups must be anchored and listed: {records:?}"
        );
        assert!(records.iter().any(|r| r.key_path == HKCU_SYSTEM_POLICY_KEY));
        assert!(records.iter().any(|r| r.key_path == HKLM_SYSTEM_POLICY_KEY));

        let restore_mock = MockCommandRunner::new();
        restore_mock.add_response("reg.exe", CmdOutput::ok(""));
        for record in &records {
            let restored = mgr
                .restore_key_with(&restore_mock, &record.file_path)
                .await
                .unwrap();
            assert!(restored.contains("Successfully restored"), "{restored}");
        }
        assert_eq!(restore_mock.executed().len(), 2);
    }

    #[tokio::test]
    async fn fix_disable_regedit_direct_respects_local_gpo_and_fails_on_reapply() {
        let dir = TempDir::new("disable_regedit_gpo_reapply");
        let hosts = dir.path().join("hosts");
        std::fs::write(&hosts, "").unwrap();

        // 1. Local User\Registry.pol enforces DisableRegistryTools -> must refuse!
        let user_pol = dir.path().join("User.pol");
        std::fs::write(
            &user_pol,
            build_preg_dword(
                r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableRegistryTools",
                1,
            ),
        )
        .unwrap();
        let direct_gpo = Arc::new(MockDirectRegistry::new(&[(
            HKCU_SYSTEM_POLICY_KEY,
            "DisableRegistryTools",
            1,
        )]));
        let mod_gpo = TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::new(MockCommandRunner::new()),
            hosts.clone(),
            dir.path().join("Machine.pol"),
            dir.path().join("b1"),
        )
        .with_user_policy_path(user_pol)
        .with_direct_registry(direct_gpo.clone());
        let err = mod_gpo
            .fix(POLICY_DISABLE_REGEDIT_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("local Group Policy"), "{err}");
        assert!(
            direct_gpo.deleted().is_empty(),
            "must not delete when managed by User\\Registry.pol"
        );

        // 2. Something re-applies DisableRegistryTools immediately -> honest Err.
        let direct_sticky = Arc::new(MockDirectRegistry::reapplying(&[(
            HKCU_SYSTEM_POLICY_KEY,
            "DisableRegistryTools",
            1,
        )]));
        let mod_sticky = TweaksModule::with_paths(
            ModuleConfig {
                auto_backup_registry: false,
                ..ModuleConfig::default()
            },
            Arc::new(MockCommandRunner::new()),
            hosts,
            dir.path().join("Machine2.pol"),
            dir.path().join("b2"),
        )
        .with_user_policy_path(dir.path().join("User2.pol"))
        .with_direct_registry(direct_sticky);
        let err2 = mod_sticky
            .fix(POLICY_DISABLE_REGEDIT_ID, None)
            .await
            .unwrap_err();
        assert!(err2.contains("still in effect"), "{err2}");
    }
}

#[cfg(test)]
mod bitlocker_rollback_tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;

    fn build_bcd_module(runner: MockCommandRunner, dir: &std::path::Path) -> TweaksModule {
        TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::new(runner),
            dir.join("hosts"),
            dir.join("Registry.pol"),
            dir.join("backups"),
        )
        .with_windows_root(PathBuf::from(r"D:\Windows"))
    }

    fn testsigning_active_json() -> String {
        format!(
            r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_TEST_SIGNING},"boolean":true}}]}}"#
        )
    }

    #[tokio::test]
    async fn fix_bcd_re_enables_bitlocker_on_bcdedit_failure_and_spawn_error() {
        let dir = TempDir::new("bcd_bl_rollback_bcdedit");
        let before = testsigning_active_json();

        // 1. bcdedit /deletevalue exits non-zero -> rollback succeeds.
        let mock_exit = MockCommandRunner::new();
        mock_exit.add_response("BcdStore", CmdOutput::ok(&before));
        mock_exit.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_exit.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_exit.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_exit.add_response(
            "bcdedit.exe /deletevalue {current} testsigning",
            CmdOutput::failed(1, "The element data type specified is not recognized."),
        );
        mock_exit.add_response(
            "manage-bde.exe -protectors -enable D:",
            CmdOutput::ok("Protectors enabled."),
        );

        let err = build_bcd_module(mock_exit.clone(), &dir.path().join("exit"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await
            .unwrap_err();
        assert!(
            err.contains("bcdedit /deletevalue {current} testsigning failed"),
            "{err}"
        );
        assert!(
            err.contains("BitLocker protection on D: was re-enabled"),
            "{err}"
        );
        let cmds = mock_exit.executed();
        let disable_pos = cmds
            .iter()
            .position(|c| c.contains("manage-bde.exe -protectors -disable D: -rc 1"))
            .expect("must disable BitLocker first");
        let del_pos = cmds
            .iter()
            .position(|c| c.contains("bcdedit.exe /deletevalue {current} testsigning"))
            .expect("must run bcdedit /deletevalue");
        let enable_pos = cmds
            .iter()
            .position(|c| c.contains("manage-bde.exe -protectors -enable D:"))
            .expect("must roll back BitLocker on bcdedit failure");
        assert!(disable_pos < del_pos && del_pos < enable_pos, "{cmds:?}");

        // 2. bcdedit /deletevalue runner returns Err(...) -> rollback succeeds.
        let mock_spawn = MockCommandRunner::new();
        mock_spawn.add_response("BcdStore", CmdOutput::ok(&before));
        mock_spawn.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_spawn.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_spawn.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        // No response for bcdedit /deletevalue -> MockCommandRunner returns Err(...)
        mock_spawn.add_response(
            "manage-bde.exe -protectors -enable D:",
            CmdOutput::ok("Protectors enabled."),
        );

        let err_spawn = build_bcd_module(mock_spawn.clone(), &dir.path().join("spawn"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await
            .unwrap_err();
        assert!(
            err_spawn.contains("BitLocker protection on D: was re-enabled"),
            "{err_spawn}"
        );
        assert!(
            mock_spawn
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable D:")),
            "{:?}",
            mock_spawn.executed()
        );
    }

    #[tokio::test]
    async fn fix_bcd_keeps_bitlocker_suspended_on_readback_mismatch_or_error() {
        let dir = TempDir::new("bcd_bl_no_rollback_readback");
        let before = testsigning_active_json();

        // 1. bcdedit /deletevalue succeeds, then read-back still shows testsigning active
        // -> MUST NOT re-enable BitLocker (BCD may already have been mutated; PCR 11).
        let mock_mismatch = MockCommandRunner::new();
        mock_mismatch.add_response("BcdStore", CmdOutput::ok(&before));
        mock_mismatch.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_mismatch.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_mismatch.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_mismatch.add_response(
            "bcdedit.exe /deletevalue {current} testsigning",
            CmdOutput::ok(""),
        );

        let err = build_bcd_module(mock_mismatch.clone(), &dir.path().join("mismatch"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("still active"), "{err}");
        assert!(
            err.contains("BitLocker protection on D: remains suspended for one reboot"),
            "{err}"
        );
        assert!(
            !mock_mismatch
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "must NOT re-enable BitLocker after bcdedit succeeded: {:?}",
            mock_mismatch.executed()
        );

        // 2. bcdedit /deletevalue succeeds, then read-back query fails
        // -> MUST NOT re-enable BitLocker.
        let mock_read_err = MockCommandRunner::new();
        mock_read_err.add_response("BcdStore", CmdOutput::ok(&before));
        mock_read_err.add_response_after(
            "/deletevalue {current} testsigning",
            "BcdStore",
            CmdOutput::ok(r#"{"ok":false,"error":"WMI unavailable"}"#),
        );
        mock_read_err.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_read_err.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_read_err.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_read_err.add_response(
            "bcdedit.exe /deletevalue {current} testsigning",
            CmdOutput::ok(""),
        );

        let err2 = build_bcd_module(mock_read_err.clone(), &dir.path().join("read_err"))
            .fix(BCD_TEST_SIGNING_ID, None)
            .await
            .unwrap_err();
        assert!(
            err2.contains("BitLocker protection on D: remains suspended for one reboot"),
            "{err2}"
        );
        assert!(
            !mock_read_err
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe -protectors -enable")),
            "must NOT re-enable BitLocker on read-back error after bcdedit succeeded: {:?}",
            mock_read_err.executed()
        );
    }

    #[tokio::test]
    async fn fix_bcd_warns_prominently_when_bitlocker_rollback_also_fails() {
        let dir = TempDir::new("bcd_bl_rollback_fail");
        let before = format!(
            r#"{{"ok":true,"logical_cpus":8,"elements":[{{"type":{BCD_TYPE_NO_INTEGRITY_CHECKS},"boolean":true}}]}}"#
        );

        // 1. Rollback exits non-zero.
        let mock_exit = MockCommandRunner::new();
        mock_exit.add_response("BcdStore", CmdOutput::ok(&before));
        mock_exit.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_exit.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_exit.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_exit.add_response(
            "bcdedit.exe /deletevalue {current} nointegritychecks",
            CmdOutput::failed(1, "Access is denied."),
        );
        mock_exit.add_response(
            "manage-bde.exe -protectors -enable D:",
            CmdOutput::failed(1, "TPM error"),
        );

        let err = build_bcd_module(mock_exit.clone(), &dir.path().join("exit"))
            .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
            .await
            .unwrap_err();
        assert!(err.contains("Access is denied"), "{err}");
        assert!(
            err.contains("WARNING: BitLocker protectors remain suspended on D:"),
            "{err}"
        );
        assert!(err.contains("manage-bde -protectors -enable D:"), "{err}");
        assert!(err.contains("TPM error"), "{err}");

        // 2. Rollback command fails to spawn (runner Err).
        let mock_spawn = MockCommandRunner::new();
        mock_spawn.add_response("BcdStore", CmdOutput::ok(&before));
        mock_spawn.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_spawn.add_response("Win32_EncryptableVolume", CmdOutput::ok("PROTECTED\n"));
        mock_spawn.add_response(
            "manage-bde.exe -protectors -disable D: -rc 1",
            CmdOutput::ok("Protectors suspended."),
        );
        mock_spawn.add_response(
            "bcdedit.exe /deletevalue {current} nointegritychecks",
            CmdOutput::failed(1, "Access is denied."),
        );
        // No mock response for -enable -> runner returns Err(...)

        let err_spawn = build_bcd_module(mock_spawn.clone(), &dir.path().join("spawn"))
            .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
            .await
            .unwrap_err();
        assert!(
            err_spawn.contains("WARNING: BitLocker protectors remain suspended on D:"),
            "{err_spawn}"
        );
        assert!(
            err_spawn.contains("manage-bde -protectors -enable D:"),
            "{err_spawn}"
        );

        // 3. BitLocker OFF -> failure must NOT invoke manage-bde at all.
        let mock_off = MockCommandRunner::new();
        mock_off.add_response("BcdStore", CmdOutput::ok(&before));
        mock_off.add_response("bcdedit.exe /export ", CmdOutput::ok(""));
        mock_off.add_response("Win32_EncryptableVolume", CmdOutput::ok("OFF\n"));
        mock_off.add_response(
            "bcdedit.exe /deletevalue {current} nointegritychecks",
            CmdOutput::failed(1, "Access is denied."),
        );

        let err_off = build_bcd_module(mock_off.clone(), &dir.path().join("off"))
            .fix(BCD_NO_INTEGRITY_CHECKS_ID, None)
            .await
            .unwrap_err();
        assert!(!err_off.contains("BitLocker"), "{err_off}");
        assert!(
            !mock_off
                .executed()
                .iter()
                .any(|c| c.contains("manage-bde.exe")),
            "{:?}",
            mock_off.executed()
        );
    }
}
