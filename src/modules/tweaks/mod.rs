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

mod defender;
mod devices;
mod hosts;
mod policies;
/// Why a service cannot start, down to the device, for the tweaks check.
pub mod service_chain;
mod services;

#[cfg(test)]
mod tests;

pub use crate::utils::registry::{WU_POLICY_KEY, drivers_excluded_from_updates};
pub use defender::{
    DEFENDER_OFF, DEFENDER_POLICY_KEY, DefenderStatus, defender_policy_hit, parse_defender_status,
    parse_entra_joined,
};
pub(crate) use devices::device_name;
pub use devices::{SPLIT_THRESHOLD_ID, keeps_services_grouped};
pub use hosts::{HostsBlock, hosts_blocks, is_needed_endpoint, unblock_hosts};
pub use policies::{PolicyHit, WU_CHECK_HIDDEN, policy_hits, store_policies_apply};

use defender::{DEFENDER_STATUS_SCRIPT, POLICY_REFRESH_ARGS};
use devices::{
    CHAIN_ID_PREFIX, CONTROL_KEY, DEFAULT_SPLIT_THRESHOLD_KB, DEVICE_DISABLED, DEVICE_ID_PREFIX,
    ENUM_KEY, NEEDS_RESTART, SPLIT_THRESHOLD, chain_details, chain_issue_id, core_device,
    device_issue_id, driver_off_issue_id, enable_device_script, head_name,
};
use hosts::replace_file;
use policies::{CURRENT_VERSION_KEY, STORE_POLICY_KEY, is_value_set_in_preg, policy_benefit};
use services::{
    CORE_SERVICES, CoreService, StartMode, service_benefit, service_issue_id, service_key,
};

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::pnp::{PnpDevice, Remedy, meaning, remedy};
use crate::utils::registry;
use crate::utils::service::{self, SERVICE_DISABLED};
use crate::utils::system_info::{RamSource, real_ram};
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
    backup_dir: PathBuf,
    /// How long Defender gets to switch its protection on after the policy
    /// is gone, before each of three looks.
    defender_wait: Duration,
    ram: RamSource,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check
// finished. Policies left alone because the PC is in a domain or joined
// to Entra ID are not here: that is a verdict, not a gap.
const CORE_SERVICES_NOT_CHECKED: &str =
    "Some core Windows services were not checked: their start types could not be read.";
const SYSTEM_DEVICES_NOT_CHECKED: &str =
    "Windows' system devices were not checked: Windows did not list the devices.";
const SERVICE_CHAINS_NOT_CHECKED: &str = "Services that stopped with an error were not followed to their devices: Windows did not list the services.";
const SERVICE_GROUPING_NOT_CHECKED: &str =
    "How Windows groups its services was not checked: the setting could not be read.";
const POLICIES_NOT_CHECKED: &str =
    "Windows Update, Store and Defender policies were not checked: they could not be read.";
const MEMBERSHIP_NOT_KNOWN: &str = "Windows Update, Store and Defender policies were not checked: Windows did not say whether this PC belongs to an organisation.";
const DEFENDER_POLICY_NOT_CHECKED: &str = "A policy that switches Defender off was not judged: neither Defender nor Windows Security answered.";
const HOSTS_NOT_CHECKED: &str = "The hosts file was not checked: it could not be read.";

impl TweaksModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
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
        Self {
            config,
            runner,
            hosts_path,
            local_policy_path,
            backup_dir,
            defender_wait: Duration::from_secs(5),
            ram: real_ram(),
            not_checked: Default::default(),
        }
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
    /// puts back. `false` when `dsregcmd` did not say: the policies are then
    /// judged as before.
    async fn entra_joined(&self) -> bool {
        self.runner
            .run("dsregcmd.exe", &["/status"], Duration::from_secs(15))
            .await
            .is_ok_and(|out| parse_entra_joined(&out.stdout))
    }

    async fn current_policy_hits(&self) -> Result<Vec<PolicyHit>, String> {
        let wu = registry::query(&*self.runner, WU_POLICY_KEY, true)
            .await?
            .unwrap_or_default();
        let store = registry::query(&*self.runner, STORE_POLICY_KEY, false)
            .await?
            .unwrap_or_default();
        let defender = registry::query(&*self.runner, DEFENDER_POLICY_KEY, true)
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
        Ok(hits)
    }

    /// Whether a `(key, value)` pair is actively set in the local Group Policy
    /// `Registry.pol` file, which re-applies it on the next policy refresh
    /// however often it is deleted from the registry.
    async fn first_local_policy_value<'a>(&self, values: &[(&'a str, &'a str)]) -> Option<&'a str> {
        let path = self.local_policy_path.clone();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(&path))
            .await
            .ok()?
            .ok()?;
        values
            .iter()
            .find(|(key, name)| is_value_set_in_preg(&bytes, key, name))
            .map(|(_, name)| *name)
    }

    async fn fix_policy(&self, issue_id: &str) -> Result<String, String> {
        let hit = self
            .current_policy_hits()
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
            .current_policy_hits()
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
        if service::start_type(&*self.runner, svc.name).await? == Some(SERVICE_DISABLED) {
            return Err(format!(
                "Windows accepted the change but '{}' is still disabled - a group policy may enforce it",
                svc.name
            ));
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
        "Finds what tweak and debloat tools leave behind: disabled core services and system devices, services kept in shared processes, update, Store and Defender policies, and hosts entries that block Windows"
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
        if unreadable_services > 0 {
            self.not_checked.push(CORE_SERVICES_NOT_CHECKED);
        }
        let services_summary = if unreadable_services > 0 {
            format!(
                "{} of {} core services disabled ({} could not be checked).",
                disabled,
                CORE_SERVICES.len(),
                unreadable_services
            )
        } else {
            format!(
                "{} of {} core services disabled.",
                disabled,
                CORE_SERVICES.len()
            )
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
        // Only a PC WMI calls standalone is judged: on a domain member these
        // policies are its administrators' to set, and a PC whose membership
        // could not be read may be one.
        let membership = self.part_of_domain().await;
        let entra = membership == Some(false) && self.entra_joined().await;
        if membership != Some(false) || entra {
            let why = if entra {
                "This PC is joined to Entra ID, whose administrators set these policies on purpose."
            } else if membership == Some(true) {
                "This PC is joined to a domain, whose administrators set these policies on purpose."
            } else {
                self.not_checked.push(MEMBERSHIP_NOT_KNOWN);
                "WMI did not say whether this PC is joined to a domain, so its policies were not judged."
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
            match self.current_policy_hits().await {
                Ok(hits) => {
                    for hit in hits {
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
                                Some(status)
                                    if status.realtime_failed && status.antivirus_failed =>
                                {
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
                                        format!(
                                            "{} protects this PC",
                                            status.other_antivirus.join(", ")
                                        )
                                    };
                                    send_progress(
                                        &progress_tx,
                                        self.id(),
                                        70,
                                        "Defender policy left alone",
                                        Some(&format!(
                                            "A policy switches Defender off, but {why}."
                                        )),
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
                            let mut keys: Vec<&str> =
                                hit.values.iter().map(|(key, _)| *key).collect();
                            keys.sort_unstable();
                            keys.dedup();
                            for key in keys {
                                steps.push(format!("Back up {key} to the registry backups"));
                            }
                        }
                        steps.extend(
                            hit.values
                                .iter()
                                .map(|(key, name)| format!("reg delete \"{key}\" /v {name} /f")),
                        );
                        if hit.id == DEFENDER_OFF {
                            steps.push(format!("gpupdate {}", POLICY_REFRESH_ARGS.join(" ")));
                            steps.push(
                                "Check that Defender's real-time protection is on".to_string(),
                            );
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
                }
                Err(e) => {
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
        }

        // 4. hosts
        send_progress(
            &progress_tx,
            self.id(),
            80,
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
        if let Some(svc) = CORE_SERVICES
            .iter()
            .find(|svc| service_issue_id(svc.name) == issue_id)
        {
            return self.fix_service(svc).await;
        }
        if issue_id.starts_with("tweak_policy_") {
            return self.fix_policy(issue_id).await;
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
        Err(format!("Unknown tweaks issue id: {issue_id}"))
    }
}
