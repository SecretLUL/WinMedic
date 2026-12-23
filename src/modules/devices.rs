//! Devices Windows reports a problem for: stopped, or without a driver.
//!
//! This is the yellow warning sign in Device Manager, which few people ever
//! open. A USB port, the sound or the webcam that stopped working usually
//! shows up there with a problem code, and restarting the device - what
//! unplugging it and plugging it back in does - often brings it back.
//!
//! Only problem codes and device instance IDs decide, which are the same in
//! every display language; the device's name is for showing only. They come
//! from the device manager itself, see [`crate::utils::pnp`].

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::audio_health;
use crate::modules::opengl_driver::{self, DriverStore};
use crate::modules::vulkan_driver::{self, VulkanEnv};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, Repaired, send_progress};
use crate::safety::reg_backup::default_backup_dir;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
pub(crate) use crate::utils::pnp::slug;
use crate::utils::pnp::{NO_DRIVER, PnpDevice};
pub use crate::utils::pnp::{Remedy, meaning, remedy};
use crate::utils::registry::{
    RegView, RegistryStore, SafeRegistry, WU_POLICY_KEY, WindowsRegistryStore,
    drivers_excluded_from_updates,
};
use crate::utils::service::{
    self, RestartOutcome, SERVICE_AUTO_START, SERVICE_DISABLED, SERVICE_STOPPED, ScopedStopError,
    ScopedStopOutput, ScopedStopPolicy,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

const CURRENT_VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
/// The build that brought `pnputil /restart-device` and `/scan-devices`.
const PNPUTIL_REPAIR_BUILD: u32 = 19041;
/// What to do where pnputil cannot.
const OLD_PNPUTIL: &str = "This Windows cannot restart devices from the command line (that needs Windows 10 2004 or later). In Device Manager, right-click the device and choose Disable device, then Enable device, or Scan for hardware changes.";

pub type Device = PnpDevice;

impl Device {
    /// `'Brio 500'`, or `an unknown device (ACPI\AMDI0204)` for one without
    /// a name - the part of the instance ID that names the hardware, which is
    /// what to search for.
    pub fn label(&self) -> String {
        if self.name.trim().is_empty() {
            let hardware = self
                .instance_id
                .rsplit_once('\\')
                .map_or(self.instance_id.as_str(), |(hardware, _)| hardware);
            format!("an unknown device ({hardware})")
        } else {
            format!("'{}'", self.name.trim())
        }
    }

    /// The id of the finding about this device, or `None` when its problem
    /// is not a fault. It carries the remedy, so a repair never acts on a
    /// device whose problem has changed since the scan.
    pub fn finding_id(&self) -> Option<String> {
        let prefix = match remedy(self.problem) {
            Remedy::None => return None,
            Remedy::FindDriver => NO_DRIVER_ID,
            Remedy::Restart => FAILED_ID,
            Remedy::Advice => CANNOT_START_ID,
        };
        Some(format!("{prefix}{}", slug(&self.instance_id)))
    }

    fn details(&self) -> String {
        format!(
            "Device: {}\nInstance ID: {}\nSetup class: {}\nProblem code: {} ({})",
            if self.name.is_empty() {
                "(no name)"
            } else {
                &self.name
            },
            self.instance_id,
            if self.class.is_empty() {
                "(none)"
            } else {
                &self.class
            },
            self.problem,
            meaning(self.problem)
        )
    }
}

const NO_DRIVER_ID: &str = "dev_no_driver_";
const FAILED_ID: &str = "dev_failed_";
const CANNOT_START_ID: &str = "dev_cannot_start_";
const DRIVERS_EXCLUDED_ID: &str = "dev_wu_drivers_excluded";
/// The advice finding's title, which the failed search for a driver quotes.
const DRIVERS_EXCLUDED_TITLE: &str = "Windows Update is not allowed to deliver drivers";

/// Where the policy is switched off, after the ADMX and ADML in
/// `C:\Windows\PolicyDefinitions`.
const POLICY_OFF: &str = "If nobody set it on purpose: gpedit.msc -> Computer Configuration -> Administrative Templates -> Windows Components -> Windows Update -> Manage updates offered from Windows Update -> Do not include drivers with Windows Updates -> Not configured. Then look under Settings -> Windows Update -> Advanced options -> Optional updates.";

/// What to do about a problem a device restart cannot clear: the
/// recommendation and its steps.
fn advice(problem: u32) -> (&'static str, &'static str) {
    match problem {
        14 | 38 => ("Restart Windows", RESTART_WINDOWS),
        32 => (
            "Reinstall its driver, which switches its service back on - a tweak tool may have switched it off",
            REINSTALL_DRIVER,
        ),
        _ => (
            "Install a current driver from the device's manufacturer",
            REINSTALL_DRIVER,
        ),
    }
}

const RESTART_WINDOWS: &str = "Restart Windows: Start -> Power -> Restart.";
const REINSTALL_DRIVER: &str = "Update or reinstall its driver: Device Manager -> right-click the device -> Update driver, or Uninstall device and restart Windows.";

/// The print spooler's service name.
const SPOOLER: &str = "spooler";
/// A print job waiting this long is stuck, not printing.
const STUCK_JOB_AGE: Duration = Duration::from_secs(60 * 60);
/// The finding for a stuck print queue.
pub const PRINT_QUEUE_STUCK: &str = "dev_print_queue_stuck";

/// Print jobs in `dir` older than [`STUCK_JOB_AGE`], or why the folder could
/// not be read. It needs Administrator rights.
///
/// The spooler keeps each job as two files of the same name: the `.SPL` holds
/// what is printed, the `.SHD` the job's administrative data. Counted by file,
/// one stuck job read as two.
pub fn stuck_print_jobs(dir: &Path) -> Result<usize, String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("{} could not be read: {e}", dir.display()))?;
    let jobs: HashSet<String> = entries
        .flatten()
        .filter(|entry| {
            entry.metadata().is_ok_and(|meta| {
                meta.is_file()
                    && meta
                        .modified()
                        .ok()
                        .and_then(|at| at.elapsed().ok())
                        .is_some_and(|age| age >= STUCK_JOB_AGE)
            })
        })
        .filter_map(|entry| {
            entry
                .path()
                .file_stem()
                .map(|name| name.to_string_lossy().to_lowercase())
        })
        .collect();
    Ok(jobs.len())
}

/// The files left in `dir`, or why the folder could not be read.
fn files_in(dir: &Path) -> Result<usize, String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("{} could not be read: {e}", dir.display()))?;
    Ok(entries
        .flatten()
        .filter(|e| e.metadata().is_ok_and(|m| m.is_file()))
        .count())
}

pub struct DevicesModule {
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    /// `%SystemRoot%\System32\spool\PRINTERS`, where waiting print jobs are.
    spool_dir: PathBuf,
    /// The setting "Restart services automatically".
    restart_services: bool,
    /// The setting "Back up the registry before changing it".
    backup_registry: bool,
    /// Where registry backups go.
    backup_dir: PathBuf,
    /// Where the graphics cards' driver files are.
    driver_store: DriverStore,
    /// Where Vulkan ICD manifests and DLLs are probed.
    vulkan_env: VulkanEnv,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then it was a line of the scan log only.
const OPENGL_NOT_CHECKED: &str =
    "The OpenGL driver of a graphics card was not checked: its settings could not be read.";
const PRINT_QUEUE_NOT_CHECKED: &str =
    "The print queue was not checked: the Print Spooler or its folder could not be read.";

impl Default for DevicesModule {
    fn default() -> Self {
        Self::new()
    }
}

impl DevicesModule {
    pub fn new() -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(runner).with_registry(registry)
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        let root = crate::utils::cmd::windows_root();
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            runner,
            registry,
            spool_dir: root.join(r"System32\spool\PRINTERS"),
            restart_services: true,
            backup_registry: true,
            backup_dir: default_backup_dir(),
            driver_store: DriverStore::of_this_windows(),
            vulkan_env: VulkanEnv::for_this_pc(),
            not_checked: Default::default(),
        }
    }

    /// Inject a [`RegistryStore`] (live Win32 adapter or in-memory test adapter).
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.backup_registry)
    }

    /// Whether a repair may stop a service and start it again: the setting
    /// "Restart services automatically".
    pub fn restarting_services(mut self, allowed: bool) -> Self {
        self.restart_services = allowed;
        self
    }

    /// Whether a repair backs up a registry value before changing it: the
    /// setting "Back up the registry before changing it".
    pub fn backing_up_registry(mut self, on: bool) -> Self {
        self.backup_registry = on;
        self
    }

    /// For tests: the print jobs are in this folder.
    pub fn with_spool_dir(mut self, dir: PathBuf) -> Self {
        self.spool_dir = dir;
        self
    }

    /// For tests: registry backups go into this folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// For tests: the driver store is this one.
    pub fn with_driver_store(mut self, store: DriverStore) -> Self {
        self.driver_store = store;
        self
    }

    /// For tests: inject a synthetic Vulkan ICD filesystem environment.
    pub fn with_vulkan_env(mut self, env: VulkanEnv) -> Self {
        self.vulkan_env = env;
        self
    }

    /// The finding for a print queue that is stuck: jobs waiting for over an
    /// hour, or a spooler that should run and does not. `None` when printing
    /// is fine, the spooler is switched off on purpose, or `sc` did not say.
    async fn print_queue_finding(&self) -> Option<Issue> {
        let start_type = match service::start_type(&*self.runner, SPOOLER).await {
            Ok(Some(start_type)) => start_type,
            Ok(None) | Err(_) => {
                self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
                return None;
            }
        };
        if start_type == SERVICE_DISABLED {
            // Switched off on purpose, often against PrintNightmare.
            return None;
        }
        let state = match service::state(&*self.runner, SPOOLER).await {
            Ok(Some(state)) => state,
            Ok(None) | Err(_) => {
                self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
                return None;
            }
        };
        let stuck = match stuck_print_jobs(&self.spool_dir) {
            Ok(stuck) => stuck,
            Err(_) => {
                self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
                0
            }
        };
        let stopped = start_type == SERVICE_AUTO_START && state == SERVICE_STOPPED;
        if stuck == 0 && !stopped {
            return None;
        }
        let title = if stuck > 0 {
            format!("{stuck} print job(s) stuck for more than an hour")
        } else {
            "The print spooler is not running".to_string()
        };
        Some(
            Issue::new(
                PRINT_QUEUE_STUCK,
                self.id(),
                title,
                "Devices & Drivers",
                Severity::Warning,
                // It stops the spooler and what depends on it, and deletes
                // every waiting job: not "zero disruption".
                RiskScore::Medium,
                "Nothing prints while the queue is stuck: a damaged print job blocks every job behind it, or stops the print spooler whenever it starts. Clearing the queue deletes every waiting job; print them again afterwards.",
                format!(
                    "sc qc spooler: START_TYPE {start_type}\nsc query spooler: STATE {state}\n{}: {stuck} print job(s) older than an hour",
                    self.spool_dir.display()
                ),
                "Clear the print queue and restart the print spooler",
                vec![
                    "net stop spooler, after the running services that depend on it".to_string(),
                    format!("Delete the files in {}", self.spool_dir.display()),
                    "net start spooler, then those services".to_string(),
                ],
            )
            .with_benefit(RepairBenefit::Devices)
            .with_pace(RepairPace::Quick)
            .with_deletes_files(true),
        )
    }

    /// Stop the spooler, after the services that depend on it, and check it
    /// stopped, delete the waiting jobs, start them all again, then check
    /// they run and the folder is empty. Both `Ok` and `Err` paths await
    /// synchronous restart inline; a cancelled repair still restarts what it
    /// stopped via the scoped guard's drop safety net.
    async fn clear_print_queue(&self) -> Result<String, String> {
        let restart_note = |restart: &RestartOutcome| {
            restart.error_note(
                "The stopped services were started again.",
                "Restart Windows to start them.",
                "Restart Windows if printing fails.",
            )
        };

        let outcome = service::with_stopped_services(
            self.runner.clone(),
            &[SPOOLER],
            ScopedStopPolicy {
                auto_restart_services: self.restart_services,
                require_enabled: false,
            },
            || async {
                let entries = std::fs::read_dir(&self.spool_dir)
                    .map_err(|e| format!("{} could not be read: {e}", self.spool_dir.display()))?;
                let mut deleted = 0usize;
                for entry in entries.flatten() {
                    if entry.metadata().is_ok_and(|m| m.is_file())
                        && std::fs::remove_file(entry.path()).is_ok()
                    {
                        deleted += 1;
                    }
                }
                Ok::<_, String>(deleted)
            },
        )
        .await;

        let ScopedStopOutput {
            value: deleted,
            restart,
        } = match outcome {
            Ok(out) => out,
            Err(ScopedStopError::RestartDisallowed) => {
                return Err(
                    "Skipped: clearing the print queue stops the print spooler and starts it again. Turn on 'Restart services automatically' in the settings."
                        .to_string(),
                );
            }
            Err(ScopedStopError::StopFailed { error, restart }) => {
                return Err(format!(
                    "{error}, so no print job was deleted. {}",
                    restart_note(&restart)
                ));
            }
            Err(ScopedStopError::WorkFailed { error, restart }) => {
                return Err(format!(
                    "The print queue could not be cleared: {error}. {}",
                    restart_note(&restart)
                ));
            }
            Err(
                ScopedStopError::NotInstalled(s)
                | ScopedStopError::Disabled(s)
                | ScopedStopError::ConfigQueryFailed { error: s, .. },
            ) => return Err(s),
        };

        let not_running = match restart {
            RestartOutcome::AllRunning => Vec::new(),
            RestartOutcome::NotRunning(list) => list,
            RestartOutcome::VerifyFailed(e) => return Err(e),
        };

        let left = files_in(&self.spool_dir).map_err(|e| {
            format!("The print spooler runs again, but the print queue could not be checked: {e}")
        })?;
        if let Some((_, state)) = not_running.iter().find(|(name, _)| name == SPOOLER) {
            return Err(format!(
                "{deleted} print job file(s) deleted, but the print spooler did not start again (state {state:?}). Restart Windows; if it stops again, a printer driver is the likely cause."
            ));
        }
        if !not_running.is_empty() {
            return Err(format!(
                "The print queue was cleared ({deleted} file(s)) and the print spooler runs again, but these services that depend on it did not start again: {}. Restart Windows to start them.",
                RestartOutcome::format_not_running(&not_running)
            ));
        }
        if left > 0 {
            return Err(format!(
                "The print spooler runs again, but {left} file(s) in {} could not be deleted.",
                self.spool_dir.display()
            ));
        }
        Ok(format!(
            "The print queue was cleared ({deleted} file(s)) and the print spooler runs again. Print the documents again."
        ))
    }

    /// The connected devices that report a problem.
    async fn problem_devices(&self) -> Result<Vec<Device>, String> {
        let mut devices = self.runner.connected_devices().await?;
        devices.retain(|d| d.problem != 0);
        Ok(devices)
    }

    /// The device a finding is about, if it still has the problem the finding
    /// was raised for.
    async fn device_for(&self, issue_id: &str) -> Result<Option<Device>, String> {
        Ok(self
            .problem_devices()
            .await?
            .into_iter()
            .find(|d| d.finding_id().as_deref() == Some(issue_id)))
    }

    /// The device again after a repair, or `None` when it is gone.
    async fn read_back(&self, device: &Device) -> Result<Option<Device>, String> {
        Ok(self
            .runner
            .connected_devices()
            .await?
            .into_iter()
            .find(|d| d.instance_id.eq_ignore_ascii_case(&device.instance_id)))
    }

    /// Whether this Windows' pnputil has `/restart-device` and
    /// `/scan-devices`: Windows 10 2004 (build 19041) and later. Unknown
    /// counts as yes, as it did before.
    async fn pnputil_can_repair(&self) -> bool {
        let Ok(value) = self
            .safe_registry()
            .read_value(CURRENT_VERSION_KEY, "CurrentBuild", RegView::Default)
            .await
        else {
            return true;
        };
        value
            .and_then(|v| v.data.trim().parse::<u32>().ok())
            .is_none_or(|build| build >= PNPUTIL_REPAIR_BUILD)
    }

    /// `pnputil /restart-device`, then the problem code again.
    ///
    /// pnputil says nothing: refused with "access denied" it still exits 0,
    /// and it reports a successful restart for a device that goes on
    /// failing. Only the device's state afterwards counts.
    async fn restart(&self, issue_id: &str) -> Result<String, String> {
        let Some(device) = self.device_for(issue_id).await? else {
            return Ok(
                "The device works again or is no longer connected - nothing to restart."
                    .to_string(),
            );
        };
        if !self.pnputil_can_repair().await {
            return Err(OLD_PNPUTIL.to_string());
        }
        let _ = self
            .runner
            .run(
                "pnputil.exe",
                &["/restart-device", &device.instance_id],
                Duration::from_secs(120),
            )
            .await;

        let label = capitalised(&device.label());
        match self.read_back(&device).await? {
            None => Ok(format!("{label} was restarted and is no longer connected.")),
            Some(after) if after.problem == 0 => {
                Ok(format!("{label} was restarted and works again."))
            }
            Some(after) => Err(format!(
                "{label} was restarted but still reports problem code {}: {}. Restart Windows; if the problem stays, update or reinstall its driver: Device Manager -> right-click the device -> Update driver, or Uninstall device.",
                after.problem,
                meaning(after.problem)
            )),
        }
    }

    /// `pnputil /scan-devices` - Device Manager's "Scan for hardware
    /// changes" - then the problem code again.
    async fn find_driver(&self, issue_id: &str) -> Result<String, String> {
        let Some(device) = self.device_for(issue_id).await? else {
            return Ok("The device has a driver by now or is no longer connected.".to_string());
        };
        if !self.pnputil_can_repair().await {
            return Err(OLD_PNPUTIL.to_string());
        }
        let _ = self
            .runner
            .run("pnputil.exe", &["/scan-devices"], Duration::from_secs(180))
            .await;

        let label = device.label();
        match self.read_back(&device).await? {
            None => Ok(format!("{} is no longer connected.", capitalised(&label))),
            Some(after) if after.problem == 0 => Ok(format!(
                "Windows found a driver for {label} and installed it."
            )),
            // With the policy, the optional drivers in Windows Update are
            // the wrong place to send anybody: name the policy instead.
            Some(after) if after.problem == NO_DRIVER => Err(if self.drivers_excluded().await {
                format!(
                    "Windows looked again and has no driver for {label}. {DRIVERS_EXCLUDED_TITLE} on this PC, so get the driver from the manufacturer's website, or switch the policy off: the finding \"{DRIVERS_EXCLUDED_TITLE}\" says where."
                )
            } else {
                format!(
                    "Windows looked again and has no driver for {label}. Look under Settings -> Windows Update -> Advanced options -> Optional updates -> Driver updates, or get the driver from the manufacturer's website."
                )
            }),
            Some(after) => Err(format!(
                "Windows installed a driver for {label}, but the device now reports problem code {}: {}. {REINSTALL_DRIVER}",
                after.problem,
                meaning(after.problem)
            )),
        }
    }

    fn finding(&self, device: &Device) -> Option<Issue> {
        let id = device.finding_id()?;
        let label = capitalised(&device.label());
        let meaning = capitalised(meaning(device.problem));
        let issue = match remedy(device.problem) {
            Remedy::None => return None,
            Remedy::FindDriver => {
                let mut issue = Issue::new(
                    id,
                    self.id(),
                    format!("{label} has no driver"),
                    "Devices & Drivers",
                    Severity::Info,
                    RiskScore::Low,
                    "Windows found this device but has no driver for it, so it does nothing. Often that is an extra function nobody misses; when something is missing, this is why.",
                    device.details(),
                    "Scan for hardware changes, which installs a driver Windows has by now",
                    vec![
                        "Run pnputil /scan-devices (Device Manager: Scan for hardware changes)"
                            .to_string(),
                        "Check that the device now has a driver".to_string(),
                    ],
                )
                .with_pace(RepairPace::Quick)
                .with_deselect_on_failure(true);
                // Windows looked for a driver when the device arrived; looking
                // again only helps when one has turned up since.
                issue.is_selected = false;
                issue
            }
            Remedy::Restart => Issue::new(
                id,
                self.id(),
                format!("{label} has stopped working"),
                "Devices & Drivers",
                Severity::Warning,
                RiskScore::Low,
                format!(
                    "{meaning}. Whatever the device does - sound, network, a USB port, the camera - is missing until it runs again. Restarting the device, like unplugging it and plugging it back in, often brings it back."
                ),
                device.details(),
                "Restart the device and check that it works",
                vec![
                    format!("Run pnputil /restart-device \"{}\"", device.instance_id),
                    "Check that the device no longer reports a problem".to_string(),
                ],
            )
            .with_benefit(RepairBenefit::Devices)
            .with_pace(RepairPace::Quick)
            .with_deselect_on_failure(true),
            Remedy::Advice => {
                let (recommendation, step) = advice(device.problem);
                Issue::new(
                    id,
                    self.id(),
                    format!("{label} cannot start"),
                    "Devices & Drivers",
                    Severity::Warning,
                    RiskScore::Low,
                    format!("{meaning}, so the device does not work."),
                    device.details(),
                    recommendation,
                    vec![step.to_string()],
                )
                .with_advice_only()
            }
        };
        Some(issue)
    }

    /// Whether a policy keeps drivers out of Windows Update. A key that
    /// cannot be read counts as no policy: the findings about the devices
    /// stand without the hint.
    async fn drivers_excluded(&self) -> bool {
        match self
            .safe_registry()
            .query_key(WU_POLICY_KEY, RegView::Default, true)
            .await
        {
            Ok(Some(keys)) => drivers_excluded_from_updates(&keys),
            _ => false,
        }
    }

    /// Advice for devices without a driver while a policy keeps drivers out
    /// of Windows Update, which is where Windows would get one.
    fn drivers_excluded_finding(&self, without_driver: &[&Device]) -> Issue {
        let devices = match without_driver.len() {
            1 => "the device that has none".to_string(),
            n => format!("the {n} devices that have none"),
        };
        let labels: Vec<String> = without_driver.iter().map(|d| d.label()).collect();
        Issue::new(
            DRIVERS_EXCLUDED_ID,
            self.id(),
            DRIVERS_EXCLUDED_TITLE,
            "Devices & Drivers",
            Severity::Info,
            RiskScore::Low,
            format!(
                "A policy keeps drivers out of Windows Update, so it cannot bring a driver for {devices} either."
            ),
            format!(
                "Policy: Do not include drivers with Windows Updates\nValue: {WU_POLICY_KEY}\\ExcludeWUDriversInQualityUpdate = 1\nWithout a driver: {}",
                labels.join(", ")
            ),
            "Get the driver from the device's manufacturer, or switch the policy off",
            vec![
                "Get the driver from the manufacturer's website".to_string(),
                POLICY_OFF.to_string(),
            ],
        )
        .with_advice_only()
    }
}

/// `an unknown device` -> `An unknown device`; a quoted name stays as it is.
fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

#[async_trait::async_trait]
impl DiagnosticModule for DevicesModule {
    fn id(&self) -> &'static str {
        "devices"
    }

    fn name(&self) -> &'static str {
        "Devices & Drivers"
    }

    fn description(&self) -> &'static str {
        "Finds devices that stopped working or have no driver, checks OpenGL and Vulkan graphics drivers, verifies core Windows audio services, and clears a stuck print queue"
    }

    fn icon(&self) -> &'static str {
        "[DEV]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        send_progress(
            &progress_tx,
            self.id(),
            10,
            "Asking Windows for devices with a problem...",
            Some("Device Manager's problem codes (SetupAPI, CfgMgr32)"),
        )
        .await;
        // One look for the devices with a problem and the graphics cards.
        let connected = self.runner.connected_devices().await?;
        let devices: Vec<Device> = connected
            .iter()
            .filter(|d| d.problem != 0)
            .cloned()
            .collect();
        let mut issues: Vec<Issue> = devices.iter().filter_map(|d| self.finding(d)).collect();
        // Older pnputil does not know the switches: its "repair" failed and
        // the message blamed the device. Leave Remedy::Advice findings alone.
        if issues.iter().any(|i| !i.advice_only) && !self.pnputil_can_repair().await {
            issues = issues
                .into_iter()
                .map(|issue| {
                    if issue.advice_only {
                        return issue;
                    }
                    let mut issue = issue.with_advice_only();
                    issue.fix_steps = vec![OLD_PNPUTIL.to_string()];
                    issue.benefit = None;
                    issue.pace = None;
                    issue
                })
                .collect();
        }

        let summary = format!(
            "{} device(s) with a problem code, {} of them worth a finding",
            devices.len(),
            issues.len()
        );

        // Only asked when it can matter: while every device has a driver, a
        // policy that keeps drivers out of Windows Update costs nothing.
        // When the policy is active, running `pnputil /scan-devices` cannot
        // pull a driver from Windows Update (#369), so convert missing-driver
        // findings into advice pointing at the manufacturer or the policy.
        let without_driver: Vec<&Device> = devices
            .iter()
            .filter(|d| remedy(d.problem) == Remedy::FindDriver)
            .collect();
        if !without_driver.is_empty() && self.drivers_excluded().await {
            for issue in &mut issues {
                if !issue.advice_only && issue.id.starts_with(NO_DRIVER_ID) {
                    issue.advice_only = true;
                    issue.is_selected = false;
                    issue.benefit = None;
                    issue.pace = None;
                    issue.recommended_fix =
                        "Get the driver from the device's manufacturer, or switch the policy off"
                            .to_string();
                    issue.fix_steps = vec![
                        "Get the driver from the manufacturer's website".to_string(),
                        POLICY_OFF.to_string(),
                    ];
                }
            }
            issues.push(self.drivers_excluded_finding(&without_driver));
        }

        let safe_reg = self.safe_registry();
        // After the pnputil check above, which is not theirs.
        for card in opengl_driver::graphics_cards(&connected) {
            send_progress(
                &progress_tx,
                self.id(),
                60,
                "Checking the graphics cards' OpenGL drivers...",
                Some(&format!(
                    "OpenGL driver of {}: reg query of its driver key",
                    card.label()
                )),
            )
            .await;
            match opengl_driver::finding(
                &safe_reg,
                &self.driver_store,
                card,
                self.id(),
                self.backup_registry,
            )
            .await
            {
                Ok(found) => issues.extend(found),
                Err(why) => {
                    // One sentence, however many cards there are.
                    self.not_checked.push(OPENGL_NOT_CHECKED);
                    send_progress(
                        &progress_tx,
                        self.id(),
                        60,
                        "Checking the graphics cards' OpenGL drivers...",
                        Some(&format!(
                            "OpenGL driver of {} not checked: {why}",
                            card.label()
                        )),
                    )
                    .await
                }
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            70,
            "Checking Vulkan ICD driver manifests...",
            Some("Checking Khronos Vulkan ExplicitLayers/Drivers registry entries..."),
        )
        .await;
        match vulkan_driver::findings(
            &safe_reg,
            &self.vulkan_env,
            &connected,
            self.id(),
            self.backup_registry,
        )
        .await
        {
            Ok(found) => issues.extend(found),
            Err(why) => {
                self.not_checked.push(vulkan_driver::VULKAN_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    72,
                    "Vulkan ICD drivers not checked",
                    Some(&format!("Vulkan ICD check skipped: {why}")),
                )
                .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            76,
            "Checking core Windows audio services...",
            Some("sc qc / sc query Audiosrv and AudioEndpointBuilder..."),
        )
        .await;
        let audio_res = audio_health::service_findings(&*self.runner, self.id()).await;
        issues.extend(audio_res.issues);
        for note in audio_res.unchecked {
            self.not_checked.push(note);
        }

        send_progress(
            &progress_tx,
            self.id(),
            85,
            "Checking the print queue...",
            Some("sc qc / sc query spooler, print jobs older than an hour"),
        )
        .await;
        issues.extend(self.print_queue_finding().await);
        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Device check complete",
            Some(&summary),
        )
        .await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        // A device that cannot start is advice: a repair run never asks.
        if issue_id.starts_with(FAILED_ID) {
            self.restart(issue_id).await
        } else if issue_id.starts_with(NO_DRIVER_ID) {
            self.find_driver(issue_id).await
        } else if issue_id == PRINT_QUEUE_STUCK {
            self.clear_print_queue().await
        } else if issue_id.starts_with(opengl_driver::ID_PREFIX) {
            let safe_reg = self.safe_registry();
            opengl_driver::repair(
                &*self.runner,
                &safe_reg,
                &self.driver_store,
                issue_id,
                self.backup_registry.then_some(self.backup_dir.as_path()),
            )
            .await
        } else if issue_id.starts_with(audio_health::AUDIO_SVC_ID_PREFIX) {
            audio_health::repair_service(&*self.runner, issue_id, self.restart_services).await
        } else if issue_id.starts_with(vulkan_driver::ORPHAN_ID_PREFIX) {
            let safe_reg = self.safe_registry();
            vulkan_driver::repair(
                &*self.runner,
                &safe_reg,
                &self.vulkan_env,
                issue_id,
                self.backup_registry.then_some(self.backup_dir.as_path()),
            )
            .await
        } else {
            Err(format!("Unknown device issue id: {issue_id}"))
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        if issue_id.starts_with(opengl_driver::ID_PREFIX) {
            let safe_reg = self.safe_registry();
            opengl_driver::repair_status(
                &*self.runner,
                &safe_reg,
                &self.driver_store,
                issue_id,
                self.backup_registry.then_some(self.backup_dir.as_path()),
            )
            .await
        } else if issue_id.starts_with(audio_health::AUDIO_SVC_ID_PREFIX) {
            audio_health::repair_service_status(&*self.runner, issue_id, self.restart_services)
                .await
        } else if issue_id.starts_with(vulkan_driver::ORPHAN_ID_PREFIX) {
            let safe_reg = self.safe_registry();
            vulkan_driver::repair_status(
                &*self.runner,
                &safe_reg,
                &self.vulkan_env,
                issue_id,
                self.backup_registry.then_some(self.backup_dir.as_path()),
            )
            .await
        } else {
            self.fix(issue_id, progress_tx).await.map(Repaired::Changed)
        }
    }
}

#[cfg(test)]
#[path = "devices_tests.rs"]
mod tests;
