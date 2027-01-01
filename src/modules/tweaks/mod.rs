//! Damage left behind by tweak, debloat, and "privacy" tools.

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
/// Traces services that cannot start down to problem devices or disabled drivers.
pub mod service_chain;
mod services;
mod shell_tools;
pub mod system_acls;
pub mod uac_pol;

#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;

pub use crate::modules::windows_rules::policies::{
    POLICY_DISABLE_ROOT_AUTO_UPDATE_ID, TLS12_CLIENT_RULE, TLS12_DISABLED_ID,
};
pub use crate::utils::registry::{WU_POLICY_KEY, drivers_excluded_from_updates};
pub use bcd::{
    BCD_NO_INTEGRITY_CHECKS_ID, BCD_NUMPROC_ID, BCD_REMOVE_MEMORY_ID, BCD_SAFE_BOOT_ID,
    BCD_TEST_SIGNING_ID, BCD_TRUNCATE_MEMORY_ID, BCD_TYPE_NO_INTEGRITY_CHECKS, BCD_TYPE_NUMPROC,
    BCD_TYPE_REMOVE_MEMORY, BCD_TYPE_SAFE_BOOT, BCD_TYPE_TEST_SIGNING, BCD_TYPE_TRUNCATE_MEMORY,
    BCD_TYPE_USE_PLATFORM_CLOCK, BCD_USE_PLATFORM_CLOCK_ID, BcdHit, BcdState, CpuCountSource,
    bcd_hits, parse_bcd_wmi_json, parse_bcdedit_enum, parse_smbios_type4_threads, real_cpu_count,
};
pub(crate) use bcd::{export_bcd_backup, run_bitlocker_guarded_bcd_mutation, system_drive_letter};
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
    ifeo_key, is_default_winlogon_shell, orphaned_debugger_target,
};

#[cfg(test)]
use crate::modules::windows_rules::policies::{
    APP_PRIVACY_POLICY_KEY, AUTH_ROOT_POLICY_KEY, HKCU_SYSTEM_POLICY_KEY, HKLM_SYSTEM_POLICY_KEY,
    HKLM_WINDOWS_SYSTEM_POLICY_KEY, TLS12_CLIENT_KEY,
};
#[cfg(test)]
use bcd::{BCD_NOT_CHECKED, BCD_WMI_SCRIPT};
#[cfg(test)]
use defender::DEFENDER_EXCLUSIONS_SCRIPT;
#[cfg(test)]
use devices::{ENUM_KEY, SERVICE_CHAINS_NOT_CHECKED};
#[cfg(test)]
use policies::MEMBERSHIP_NOT_KNOWN;
#[cfg(test)]
use profiles::PROFILES_NOT_CHECKED;
#[cfg(test)]
use services::{CONDITIONAL_SERVICES_NOT_CHECKED, WIRELESS_HARDWARE_SCRIPT};
#[cfg(test)]
use shell_tools::WINLOGON_KEY;

use crate::engine::issue::{Issue, RiskScore, Severity};
use crate::modules::windows_rules::{RuleTarget, evaluate_reg_rule, fix_reg_rule};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    InMemoryRegistryStore, RegistryStore, SafeRegistry, WindowsRegistryStore,
};
use crate::utils::system_info::{DriveTypeSource, RamSource, real_drive_type, real_ram};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

const MODULE_ID: &str = "tweaks";
const CATEGORY: &str = "Tweaks & Policies";
pub const DEFENDER_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";
const TLS_NOT_CHECKED: &str =
    "TLS 1.2 client settings were not checked: SCHANNEL registry keys could not be read.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityCenterProductState {
    Off,
    On,
    Snoozed,
    Expired,
    Unknown(u8),
}

impl SecurityCenterProductState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::On => "On",
            Self::Snoozed => "Snoozed",
            Self::Expired => "Expired",
            Self::Unknown(_) => "Unknown",
        }
    }
}

pub fn decode_product_state(s: u32) -> SecurityCenterProductState {
    match ((s >> 12) & 0xF) as u8 {
        0 => SecurityCenterProductState::Off,
        1 => SecurityCenterProductState::On,
        2 => SecurityCenterProductState::Snoozed,
        3 => SecurityCenterProductState::Expired,
        x => SecurityCenterProductState::Unknown(x),
    }
}

pub(super) fn tweak_issue(
    id: impl Into<String>,
    title: impl Into<String>,
    level: (Severity, RiskScore),
    description: impl Into<String>,
    details: impl Into<String>,
    recommendation: impl Into<String>,
    steps: Vec<String>,
) -> Issue {
    Issue::new(
        id,
        MODULE_ID,
        title,
        CATEGORY,
        level.0,
        level.1,
        description,
        details,
        recommendation,
        steps,
    )
    .with_classified_metadata()
}

pub(super) fn backup_note(enabled: bool, msg: &str) -> &str {
    if enabled { msg } else { "" }
}

#[cfg(test)]
pub(super) fn test_reg(
    s: &InMemoryRegistryStore,
    auto_backup: bool,
    dir: Option<&std::path::Path>,
) -> SafeRegistry {
    SafeRegistry::for_test(s, auto_backup, dir)
}

pub struct TweaksModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    hosts_path: PathBuf,
    local_policy_path: PathBuf,
    user_policy_path: PathBuf,
    backup_dir: PathBuf,
    defender_wait: Duration,
    ram: RamSource,
    drive_type: DriveTypeSource,
    cpu_count: CpuCountSource,
    windows_root: PathBuf,
    not_checked: crate::modules::Unchecked,
    registry: Arc<dyn RegistryStore>,
    acl_inspector: Option<Arc<dyn system_acls::AclInspector>>,
    uac_pol_seams: uac_pol::UacPolSeams,
}

impl TweaksModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let reg: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_live_os_seams(reg)
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let root = crate::utils::cmd::windows_root();
        Self::with_paths(
            config,
            runner,
            root.join(r"System32\drivers\etc\hosts"),
            root.join(r"System32\GroupPolicy\Machine\Registry.pol"),
            RegBackupManager::new().backup_dir().to_path_buf(),
        )
        .with_user_policy_path(root.join(r"System32\GroupPolicy\User\Registry.pol"))
    }

    pub(crate) fn with_live_os_seams(self, registry: Arc<dyn RegistryStore>) -> Self {
        let uac_reg = Arc::clone(&registry);
        self.with_registry(registry)
            .with_acl_inspector(Arc::new(system_acls::Win32AclInspector))
            .with_uac_pol_seams(uac_pol::UacPolSeams::production(uac_reg))
    }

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
            registry: Arc::new(InMemoryRegistryStore::new()),
            acl_inspector: None,
            uac_pol_seams: uac_pol::UacPolSeams::inert(),
        }
    }

    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }
    pub fn with_acl_inspector(mut self, i: Arc<dyn system_acls::AclInspector>) -> Self {
        self.acl_inspector = Some(i);
        self
    }
    pub fn with_uac_pol_seams(mut self, seams: uac_pol::UacPolSeams) -> Self {
        self.uac_pol_seams = seams;
        self
    }
    pub fn with_user_policy_path(mut self, path: PathBuf) -> Self {
        self.user_policy_path = path;
        self
    }
    pub fn with_defender_wait(mut self, wait: Duration) -> Self {
        self.defender_wait = wait;
        self
    }
    pub fn with_ram(mut self, ram: RamSource) -> Self {
        self.ram = ram;
        self
    }
    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }
    pub fn with_cpu_count(mut self, cpu_count: CpuCountSource) -> Self {
        self.cpu_count = cpu_count;
        self
    }
    pub fn with_windows_root(mut self, windows_root: PathBuf) -> Self {
        self.windows_root = windows_root;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::configured(
            Arc::clone(&self.registry),
            self.config.auto_backup_registry,
            &self.backup_dir,
        )
    }

    fn uac_pol_paths(&self) -> uac_pol::UacPolPaths {
        uac_pol::UacPolPaths::new(
            self.local_policy_path.clone(),
            self.user_policy_path.clone(),
            self.backup_dir.clone(),
            self.windows_root.clone(),
        )
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for TweaksModule {
    fn id(&self) -> &'static str {
        MODULE_ID
    }
    fn name(&self) -> &'static str {
        CATEGORY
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

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();
        let (safe, r, cfg, nc, win) = (
            self.safe_registry(),
            &*self.runner,
            &self.config,
            &self.not_checked,
            &self.windows_root,
        );

        issues.extend(services::scan(r, cfg, nc, &tx).await);
        issues.extend(devices::scan(r, &safe, cfg, (self.ram)(), nc, &tx).await);
        issues.extend(policies::scan(r, &safe, cfg, nc, &tx).await);
        issues.extend(defender::scan_exclusions(r, &safe, nc).await);
        let bcd_state = bcd::read_bcd_state(r, (self.cpu_count)()).await;
        issues.extend(bcd::scan_state(&bcd_state, &self.backup_dir, nc));
        issues.extend(profiles::scan(&safe, nc).await);
        issues.extend(shell_tools::scan(&safe, cfg, win, &*self.drive_type, nc).await);
        match evaluate_reg_rule(&RuleTarget::Online(&safe), &TLS12_CLIENT_RULE).await {
            Ok(Some(h)) => issues.push(h.to_issue(MODULE_ID, cfg.auto_backup_registry)),
            Ok(None) => {}
            Err(_) => nc.push(TLS_NOT_CHECKED),
        }

        send_progress(
            &tx,
            MODULE_ID,
            92,
            "Checking installer lock, PATH, file associations, and hypervisor BCD...",
            None,
        )
        .await;
        issues.extend(installer_lock::scan(r, &safe, cfg, nc).await);
        issues.extend(path_env::scan(&safe, cfg, win, nc).await);
        issues.extend(file_assoc_logon::scan(&safe, cfg, win, &*self.drive_type, nc).await);
        issues.extend(bcd_hypervisor::scan_state(&bcd_state, r, cfg, &self.backup_dir, nc).await);

        send_progress(
            &tx,
            MODULE_ID,
            95,
            "Checking Firewall, Secure Boot CA, HVCI blockers, ACLs, and UAC/Group Policy...",
            None,
        )
        .await;
        issues.extend(firewall::scan(r, &safe, cfg, nc).await);
        issues.extend(secure_boot_ca::scan(r, &safe, nc).await);
        issues.extend(hvci_blockers::scan(r, nc).await);
        if let Some(insp) = &self.acl_inspector {
            issues.extend(system_acls::scan(insp, win, nc).await);
        }
        issues.extend(
            uac_pol::scan(
                r,
                cfg,
                &self.uac_pol_paths(),
                &*self.drive_type,
                &self.uac_pol_seams,
                nc,
            )
            .await,
        );
        issues.extend(hosts::scan(&self.hosts_path, nc).await);

        send_progress(&tx, MODULE_ID, 100, "Tweak check complete", None).await;
        Ok(issues)
    }

    async fn fix(&self, id: &str, _tx: Option<Sender<FixProgress>>) -> Result<String, String> {
        let (safe, r, cfg, win) = (
            self.safe_registry(),
            &*self.runner,
            &self.config,
            &self.windows_root,
        );
        if let Some(svc) = services::service_for_issue(id) {
            return services::fix(svc, r, &safe, cfg).await;
        }
        if id.starts_with("tweak_policy_") {
            return policies::fix(
                id,
                r,
                &safe,
                cfg,
                &self.local_policy_path,
                &self.user_policy_path,
                self.defender_wait,
            )
            .await;
        }
        if id.starts_with(bcd::BCD_ID_PREFIX) {
            return bcd::fix(id, r, &self.backup_dir, win, (self.cpu_count)()).await;
        }
        if id.starts_with(IFEO_ID_PREFIX) {
            return shell_tools::fix_ifeo(id, &safe, cfg, win, &*self.drive_type).await;
        }
        if id == WINLOGON_SHELL_ID {
            return shell_tools::fix_winlogon_shell(&safe, cfg, win).await;
        }
        if id == TLS12_DISABLED_ID {
            let changed = fix_reg_rule(
                &RuleTarget::Online(&safe),
                &TLS12_CLIENT_RULE,
                "Before re-enabling SCHANNEL TLS 1.2 Client",
            )
            .await?;
            return Ok(if changed.is_empty() {
                "TLS 1.2 client is already enabled - nothing to change.".into()
            } else {
                format!(
                    "Re-enabled TLS 1.2 client in SCHANNEL. Restart Windows.{}",
                    backup_note(safe.auto_backup(), " A registry backup was taken first.")
                )
            });
        }
        if id.starts_with(devices::DEVICE_ID_PREFIX) || id.starts_with(devices::CHAIN_ID_PREFIX) {
            return devices::fix_device(id, r, &safe, cfg).await;
        }
        if id == SPLIT_THRESHOLD_ID {
            return devices::fix_split_threshold(&safe, (self.ram)()).await;
        }
        if id == "tweak_hosts_blocks_windows" {
            let (hp, bd) = (self.hosts_path.clone(), self.backup_dir.clone());
            let msg = tokio::task::spawn_blocking(move || hosts::fix_hosts_blocking(&hp, &bd))
                .await
                .map_err(|e| format!("Hosts repair task failed: {e}"))??;
            let _ = r
                .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
                .await;
            return Ok(msg);
        }
        if installer_lock::handles_issue(id) {
            return installer_lock::fix(r, &safe, cfg).await;
        }
        if path_env::handles_issue(id) {
            return path_env::fix(&safe, cfg, win).await;
        }
        if file_assoc_logon::handles_issue(id) {
            return file_assoc_logon::fix(id, &safe, cfg, win, &*self.drive_type).await;
        }
        if bcd_hypervisor::handles_issue(id) {
            return bcd_hypervisor::fix(r, cfg, &self.backup_dir, win).await;
        }
        if firewall::is_firewall_issue(id) {
            return firewall::fix(r, &safe, cfg, id).await;
        }
        if system_acls::handles_issue(id) {
            let insp = self
                .acl_inspector
                .as_ref()
                .ok_or("System folder ACL inspector is not configured.")?;
            return system_acls::fix(id, r, &self.backup_dir, win, insp).await;
        }
        if uac_pol::handles_issue(id) {
            return uac_pol::fix(id, r, cfg, &self.uac_pol_paths(), &self.uac_pol_seams).await;
        }
        Err(format!("Unknown tweaks issue id: {id}"))
    }
}
