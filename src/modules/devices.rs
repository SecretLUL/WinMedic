//! Device Manager problem diagnostics, graphics/audio checks, and stuck print queue repair.
//! Decisions use language-independent problem codes and instance IDs from [`crate::utils::pnp`].

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, Repaired, audio_health,
    opengl_driver::{self, DriverStore},
    send_progress,
    vulkan_driver::{self, VulkanEnv},
};
use crate::safety::reg_backup::default_backup_dir;
pub(crate) use crate::utils::pnp::slug;
pub use crate::utils::pnp::{Remedy, meaning, remedy};
use crate::utils::{
    cmd::{CommandRunner, SystemCommandRunner},
    pnp::{NO_DRIVER, PnpDevice},
    registry::{
        InMemoryRegistryStore, RegView, RegistryStore, SafeRegistry, WU_POLICY_KEY,
        WindowsRegistryStore, drivers_excluded_from_updates,
    },
    service::{
        self, RestartOutcome, SERVICE_AUTO_START, SERVICE_DISABLED, SERVICE_STOPPED,
        ScopedStopError, ScopedStopOutput, ScopedStopPolicy,
    },
    static_facts::StaticFactsCache,
};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc::Sender;

const CURRENT_VERSION_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PNPUTIL_REPAIR_BUILD: u32 = 19041; // First build with `/restart-device` and `/scan-devices`.
const OLD_PNPUTIL: &str = "This Windows cannot restart devices from the command line (that needs Windows 10 2004 or later). In Device Manager, right-click the device and choose Disable device, then Enable device, or Scan for hardware changes.";
const NO_DRIVER_ID: &str = "dev_no_driver_";
const FAILED_ID: &str = "dev_failed_";
const CANNOT_START_ID: &str = "dev_cannot_start_";
const DRIVERS_EXCLUDED_ID: &str = "dev_wu_drivers_excluded";
const DRIVERS_EXCLUDED_TITLE: &str = "Windows Update is not allowed to deliver drivers";
const MFR_REC: &str = "Get the driver from the device's manufacturer, or switch the policy off";
const MFR_STEP: &str = "Get the driver from the manufacturer's website";
const POLICY_OFF: &str = "If nobody set it on purpose: gpedit.msc -> Computer Configuration -> Administrative Templates -> Windows Components -> Windows Update -> Manage updates offered from Windows Update -> Do not include drivers with Windows Updates -> Not configured. Then look under Settings -> Windows Update -> Advanced options -> Optional updates.";
const RESTART_WINDOWS: &str = "Restart Windows: Start -> Power -> Restart.";
const REINSTALL_DRIVER: &str = "Update or reinstall its driver: Device Manager -> right-click the device -> Update driver, or Uninstall device and restart Windows.";
const SPOOLER: &str = "spooler";
const STUCK_JOB_AGE: Duration = Duration::from_secs(60 * 60);
const OPENGL_NOT_CHECKED: &str =
    "The OpenGL driver of a graphics card was not checked: its settings could not be read.";
const PRINT_QUEUE_NOT_CHECKED: &str =
    "The print queue was not checked: the Print Spooler or its folder could not be read.";
pub const PRINT_QUEUE_STUCK: &str = "dev_print_queue_stuck";

pub type Device = PnpDevice;
impl Device {
    pub fn label(&self) -> String {
        let name = self.name.trim();
        if !name.is_empty() {
            return format!("'{name}'");
        }
        let hw = self
            .instance_id
            .rsplit_once('\\')
            .map_or(self.instance_id.as_str(), |x| x.0);
        format!("an unknown device ({hw})")
    }
    pub fn finding_id(&self) -> Option<String> {
        let p = match remedy(self.problem) {
            Remedy::None => return None,
            Remedy::FindDriver => NO_DRIVER_ID,
            Remedy::Restart => FAILED_ID,
            Remedy::Advice => CANNOT_START_ID,
        };
        Some(format!("{p}{}", slug(&self.instance_id)))
    }
    fn details(&self) -> String {
        let (id, code, mean) = (&self.instance_id, self.problem, meaning(self.problem));
        let (n, c) = (
            if self.name.is_empty() {
                "(no name)"
            } else {
                &self.name
            },
            if self.class.is_empty() {
                "(none)"
            } else {
                &self.class
            },
        );
        format!("Device: {n}\nInstance ID: {id}\nSetup class: {c}\nProblem code: {code} ({mean})")
    }
}

fn advice(p: u32) -> (&'static str, &'static str) {
    match p {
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
fn cap(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}
fn read_files(d: &Path) -> Result<Vec<std::fs::DirEntry>, String> {
    let rd = std::fs::read_dir(d).map_err(|e| format!("{} could not be read: {e}", d.display()))?;
    Ok(rd
        .flatten()
        .filter(|e| e.metadata().is_ok_and(|m| m.is_file()))
        .collect())
}
/// Counts spool jobs older than `STUCK_JOB_AGE`, deduplicating each job's `.SPL`/`.SHD` pair.
pub fn stuck_print_jobs(dir: &Path) -> Result<usize, String> {
    let mut jobs = HashSet::new();
    for e in read_files(dir)? {
        let age = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a >= STUCK_JOB_AGE)
            && let Some(s) = e.path().file_stem()
        {
            jobs.insert(s.to_string_lossy().to_lowercase());
        }
    }
    Ok(jobs.len())
}
fn files_in(dir: &Path) -> Result<usize, String> {
    read_files(dir).map(|v| v.len())
}
async fn log(tx: &Option<Sender<ModuleProgress>>, p: u8, m: &str, d: &str) {
    send_progress(tx, "devices", p, m, Some(d)).await;
}
fn turn_advice(i: &mut Issue, rec: Option<&str>, steps: Vec<String>) {
    (i.advice_only, i.is_selected, i.benefit, i.pace, i.fix_steps) =
        (true, false, None, None, steps);
    if let Some(r) = rec {
        i.recommended_fix = r.into();
    }
}

pub struct DevicesModule {
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    spool_dir: PathBuf,
    restart_services: bool,
    backup_registry: bool,
    backup_dir: PathBuf,
    driver_store: DriverStore,
    vulkan_env: VulkanEnv,
    static_facts: Option<StaticFactsCache>,
    not_checked: crate::modules::Unchecked,
}
impl Default for DevicesModule {
    fn default() -> Self {
        Self::new()
    }
}
impl DevicesModule {
    pub fn new() -> Self {
        let r: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let reg: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(r.clone()));
        Self::with_runner(r)
            .with_registry(reg)
            .with_static_facts(crate::utils::static_facts::global_cache())
    }
    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            registry: Arc::new(InMemoryRegistryStore::new()),
            spool_dir: crate::utils::cmd::windows_root().join(r"System32\spool\PRINTERS"),
            restart_services: true,
            backup_registry: true,
            backup_dir: default_backup_dir(),
            driver_store: DriverStore::of_this_windows(),
            vulkan_env: VulkanEnv::for_this_pc(),
            static_facts: None,
            not_checked: Default::default(),
        }
    }
    pub fn with_registry(mut self, r: Arc<dyn RegistryStore>) -> Self {
        self.registry = r;
        self
    }
    pub fn restarting_services(mut self, on: bool) -> Self {
        self.restart_services = on;
        self
    }
    pub fn backing_up_registry(mut self, on: bool) -> Self {
        self.backup_registry = on;
        self
    }
    pub fn with_spool_dir(mut self, d: PathBuf) -> Self {
        self.spool_dir = d;
        self
    }
    pub fn with_backup_dir(mut self, d: PathBuf) -> Self {
        self.backup_dir = d;
        self
    }
    pub fn with_driver_store(mut self, s: DriverStore) -> Self {
        self.driver_store = s;
        self
    }
    pub fn with_vulkan_env(mut self, e: VulkanEnv) -> Self {
        self.vulkan_env = e;
        self
    }
    pub fn with_static_facts(mut self, facts: StaticFactsCache) -> Self {
        self.static_facts = Some(facts);
        self
    }
    fn safe_reg(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.backup_registry)
    }

    async fn print_queue_finding(&self) -> Option<Issue> {
        let (Some(st), r) = (
            service::start_type(&*self.runner, SPOOLER)
                .await
                .ok()
                .flatten(),
            &*self.runner,
        ) else {
            self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
            return None;
        };
        if st == SERVICE_DISABLED {
            return None;
        } // Often disabled intentionally (PrintNightmare).
        let Some(state) = service::state(r, SPOOLER).await.ok().flatten() else {
            self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
            return None;
        };
        let stuck = stuck_print_jobs(&self.spool_dir).unwrap_or_else(|_| {
            self.not_checked.push(PRINT_QUEUE_NOT_CHECKED);
            0
        });
        if stuck == 0 && !(st == SERVICE_AUTO_START && state == SERVICE_STOPPED) {
            return None;
        }
        let sp = self.spool_dir.display();
        let t = if stuck > 0 {
            format!("{stuck} print job(s) stuck for more than an hour")
        } else {
            "The print spooler is not running".into()
        };
        let d = "Nothing prints while the queue is stuck: a damaged print job blocks every job behind it, or stops the print spooler whenever it starts. Clearing the queue deletes every waiting job; print them again afterwards.";
        let det = format!(
            "sc qc spooler: START_TYPE {st}\nsc query spooler: STATE {state}\n{sp}: {stuck} print job(s) older than an hour"
        );
        let rec = "Clear the print queue and restart the print spooler";
        let s = vec![
            "net stop spooler, after the running services that depend on it".into(),
            format!("Delete the files in {sp}"),
            "net start spooler, then those services".into(),
        ];
        Some(
            Issue::new(
                PRINT_QUEUE_STUCK,
                "devices",
                t,
                "Devices & Drivers",
                Severity::Warning,
                RiskScore::Medium,
                d,
                det,
                rec,
                s,
            )
            .with_benefit(RepairBenefit::Devices)
            .with_pace(RepairPace::Quick)
            .with_deletes_files(true)
            .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices)
            .with_fix_kind("dev_print_queue_stuck"),
        )
    }

    async fn clear_print_queue(&self) -> Result<String, String> {
        let note = |r: &RestartOutcome| {
            r.error_note(
                "The stopped services were started again.",
                "Restart Windows to start them.",
                "Restart Windows if printing fails.",
            )
        };
        let pol = ScopedStopPolicy {
            auto_restart_services: self.restart_services,
            require_enabled: false,
        };
        let out = service::with_stopped_services(self.runner.clone(), &[SPOOLER], pol, || async {
            Ok::<_, String>(
                read_files(&self.spool_dir)?
                    .into_iter()
                    .filter(|e| std::fs::remove_file(e.path()).is_ok())
                    .count(),
            )
        })
        .await;
        let ScopedStopOutput { value: n, restart } = match out {
            Ok(v) => v,
            Err(ScopedStopError::RestartDisallowed) => return Err("Skipped: clearing the print queue stops the print spooler and starts it again. Turn on 'Restart services automatically' in the settings.".into()),
            Err(ScopedStopError::StopFailed { error, restart }) => return Err(format!("{error}, so no print job was deleted. {}", note(&restart))),
            Err(ScopedStopError::WorkFailed { error, restart }) => return Err(format!("The print queue could not be cleared: {error}. {}", note(&restart))),
            Err(ScopedStopError::NotInstalled(s) | ScopedStopError::Disabled(s) | ScopedStopError::ConfigQueryFailed { error: s, .. }) => return Err(s),
        };
        let down = match restart {
            RestartOutcome::AllRunning => vec![],
            RestartOutcome::NotRunning(l) => l,
            RestartOutcome::VerifyFailed(e) => return Err(e),
        };
        let left = files_in(&self.spool_dir).map_err(|e| {
            format!("The print spooler runs again, but the print queue could not be checked: {e}")
        })?;
        if let Some((_, st)) = down.iter().find(|(s, _)| s == SPOOLER) {
            return Err(format!(
                "{n} print job file(s) deleted, but the print spooler did not start again (state {st:?}). Restart Windows; if it stops again, a printer driver is the likely cause."
            ));
        }
        if !down.is_empty() {
            return Err(format!(
                "The print queue was cleared ({n} file(s)) and the print spooler runs again, but these services that depend on it did not start again: {}. Restart Windows to start them.",
                RestartOutcome::format_not_running(&down)
            ));
        }
        if left > 0 {
            return Err(format!(
                "The print spooler runs again, but {left} file(s) in {} could not be deleted.",
                self.spool_dir.display()
            ));
        }
        Ok(format!(
            "The print queue was cleared ({n} file(s)) and the print spooler runs again. Print the documents again."
        ))
    }

    async fn pnputil_can_repair(&self) -> bool {
        if let Some(ref cache) = self.static_facts
            && let Some(build) = cache.get_or_init().current_build
        {
            return build >= PNPUTIL_REPAIR_BUILD;
        }
        let v = self
            .safe_reg()
            .read_value(CURRENT_VERSION_KEY, "CurrentBuild", RegView::Default)
            .await
            .ok()
            .flatten();
        v.and_then(|v| v.data.trim().parse::<u32>().ok())
            .is_none_or(|b| b >= PNPUTIL_REPAIR_BUILD)
    }

    // `pnputil` can exit 0 even when refused; only the device's re-read problem code is trusted.
    async fn pnputil_step(
        &self,
        id: &str,
        scan: bool,
    ) -> Result<Option<(Device, Option<Device>)>, String> {
        let list = self.runner.connected_devices().await?;
        let Some(dev) = list
            .into_iter()
            .find(|d| d.problem != 0 && d.finding_id().as_deref() == Some(id))
        else {
            return Ok(None);
        };
        if !self.pnputil_can_repair().await {
            return Err(OLD_PNPUTIL.into());
        }
        let _ = if scan {
            self.runner
                .run("pnputil.exe", &["/scan-devices"], Duration::from_secs(180))
                .await
        } else {
            let args = ["/restart-device", dev.instance_id.as_str()];
            self.runner
                .run("pnputil.exe", &args, Duration::from_secs(120))
                .await
        };
        let after = self
            .runner
            .connected_devices()
            .await?
            .into_iter()
            .find(|d| d.instance_id.eq_ignore_ascii_case(&dev.instance_id));
        Ok(Some((dev, after)))
    }

    async fn restart(&self, id: &str) -> Result<String, String> {
        let Some((dev, after)) = self.pnputil_step(id, false).await? else {
            return Ok(
                "The device works again or is no longer connected - nothing to restart.".into(),
            );
        };
        let l = cap(&dev.label());
        match after {
            None => Ok(format!("{l} was restarted and is no longer connected.")),
            Some(a) if a.problem == 0 => Ok(format!("{l} was restarted and works again.")),
            Some(a) => Err(format!(
                "{l} was restarted but still reports problem code {}: {}. Restart Windows; if the problem stays, update or reinstall its driver: Device Manager -> right-click the device -> Update driver, or Uninstall device.",
                a.problem,
                meaning(a.problem)
            )),
        }
    }

    async fn find_driver(&self, id: &str) -> Result<String, String> {
        let Some((dev, after)) = self.pnputil_step(id, true).await? else {
            return Ok("The device has a driver by now or is no longer connected.".into());
        };
        let l = dev.label();
        match after {
            None => Ok(format!("{} is no longer connected.", cap(&l))),
            Some(a) if a.problem == 0 => {
                Ok(format!("Windows found a driver for {l} and installed it."))
            }
            Some(a) if a.problem == NO_DRIVER => Err(if self.drivers_excluded().await {
                format!(
                    "Windows looked again and has no driver for {l}. {DRIVERS_EXCLUDED_TITLE} on this PC, so get the driver from the manufacturer's website, or switch the policy off: the finding \"{DRIVERS_EXCLUDED_TITLE}\" says where."
                )
            } else {
                format!(
                    "Windows looked again and has no driver for {l}. Look under Settings -> Windows Update -> Advanced options -> Optional updates -> Driver updates, or get the driver from the manufacturer's website."
                )
            }),
            Some(a) => Err(format!(
                "Windows installed a driver for {l}, but the device now reports problem code {}: {}. {REINSTALL_DRIVER}",
                a.problem,
                meaning(a.problem)
            )),
        }
    }

    fn finding(&self, d: &Device) -> Option<Issue> {
        let (id, l, why) = (d.finding_id()?, cap(&d.label()), cap(meaning(d.problem)));
        let mk = |t, sev, desc, rec, steps| {
            let issue = Issue::new(
                id,
                "devices",
                t,
                "Devices & Drivers",
                sev,
                RiskScore::Low,
                desc,
                d.details(),
                rec,
                steps,
            );
            let kind = crate::utils::usage_data::fix_kind(&issue.id);
            issue
                .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices)
                .with_fix_kind(kind)
        };
        Some(match remedy(d.problem) {
            Remedy::None => return None,
            Remedy::FindDriver => {
                let desc = "Windows found this device but has no driver for it, so it does nothing. Often that is an extra function nobody misses; when something is missing, this is why.";
                let steps = vec![
                    "Run pnputil /scan-devices (Device Manager: Scan for hardware changes)".into(),
                    "Check that the device now has a driver".into(),
                ];
                let mut i = mk(
                    format!("{l} has no driver"),
                    Severity::Info,
                    desc.into(),
                    "Scan for hardware changes, which installs a driver Windows has by now",
                    steps,
                )
                .with_pace(RepairPace::Quick)
                .with_deselect_on_failure(true);
                i.is_selected = false;
                i
            }
            Remedy::Restart => {
                let desc = format!(
                    "{why}. Whatever the device does - sound, network, a USB port, the camera - is missing until it runs again. Restarting the device, like unplugging it and plugging it back in, often brings it back."
                );
                let steps = vec![
                    format!("Run pnputil /restart-device \"{}\"", d.instance_id),
                    "Check that the device no longer reports a problem".into(),
                ];
                mk(
                    format!("{l} has stopped working"),
                    Severity::Warning,
                    desc,
                    "Restart the device and check that it works",
                    steps,
                )
                .with_benefit(RepairBenefit::Devices)
                .with_pace(RepairPace::Quick)
                .with_deselect_on_failure(true)
            }
            Remedy::Advice => {
                let (r, st) = advice(d.problem);
                mk(
                    format!("{l} cannot start"),
                    Severity::Warning,
                    format!("{why}, so the device does not work."),
                    r,
                    vec![st.into()],
                )
                .with_advice_only()
            }
        })
    }

    async fn drivers_excluded(&self) -> bool {
        matches!(self.safe_reg().query_key(WU_POLICY_KEY, RegView::Default, true).await, Ok(Some(k)) if drivers_excluded_from_updates(&k))
    }

    fn drivers_excluded_finding(&self, miss: &[&Device]) -> Issue {
        let who = if miss.len() == 1 {
            "the device that has none".into()
        } else {
            format!("the {} devices that have none", miss.len())
        };
        let lbls = miss
            .iter()
            .map(|d| d.label())
            .collect::<Vec<_>>()
            .join(", ");
        let det = format!(
            "Policy: Do not include drivers with Windows Updates\nValue: {WU_POLICY_KEY}\\ExcludeWUDriversInQualityUpdate = 1\nWithout a driver: {lbls}"
        );
        let desc = format!(
            "A policy keeps drivers out of Windows Update, so it cannot bring a driver for {who} either."
        );
        Issue::new(
            DRIVERS_EXCLUDED_ID,
            "devices",
            DRIVERS_EXCLUDED_TITLE,
            "Devices & Drivers",
            Severity::Info,
            RiskScore::Low,
            desc,
            det,
            MFR_REC,
            vec![MFR_STEP.into(), POLICY_OFF.into()],
        )
        .with_advice_only()
        .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices)
        .with_fix_kind("dev_wu_drivers_excluded")
    }

    async fn dispatch(&self, id: &str, status: bool) -> Result<Repaired, String> {
        let (r, reg, b) = (
            &*self.runner,
            self.safe_reg(),
            self.backup_registry.then_some(self.backup_dir.as_path()),
        );
        if id.starts_with(opengl_driver::ID_PREFIX) {
            return if status {
                opengl_driver::repair_status(r, &reg, &self.driver_store, id, b).await
            } else {
                opengl_driver::repair(r, &reg, &self.driver_store, id, b)
                    .await
                    .map(Repaired::Changed)
            };
        }
        if id.starts_with(audio_health::AUDIO_SVC_ID_PREFIX) {
            return if status {
                audio_health::repair_service_status(r, id, self.restart_services).await
            } else {
                audio_health::repair_service(r, id, self.restart_services)
                    .await
                    .map(Repaired::Changed)
            };
        }
        if id.starts_with(vulkan_driver::ORPHAN_ID_PREFIX) {
            return if status {
                vulkan_driver::repair_status(r, &reg, &self.vulkan_env, id, b).await
            } else {
                vulkan_driver::repair(r, &reg, &self.vulkan_env, id, b)
                    .await
                    .map(Repaired::Changed)
            };
        }
        match id {
            i if i.starts_with(FAILED_ID) => self.restart(i).await,
            i if i.starts_with(NO_DRIVER_ID) => self.find_driver(i).await,
            PRINT_QUEUE_STUCK => self.clear_print_queue().await,
            _ => Err(format!("Unknown device issue id: {id}")),
        }
        .map(Repaired::Changed)
    }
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

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        log(
            &tx,
            10,
            "Asking Windows for devices with a problem...",
            "SetupAPI, CfgMgr32",
        )
        .await;
        let conn = self.runner.connected_devices().await?;
        let devs: Vec<Device> = conn.iter().filter(|d| d.problem != 0).cloned().collect();
        let mut issues: Vec<Issue> = devs.iter().filter_map(|d| self.finding(d)).collect();
        // Downgrade only repairable pnputil findings on pre-2004 Windows; leave Advice findings untouched.
        if issues.iter().any(|i| !i.advice_only) && !self.pnputil_can_repair().await {
            issues
                .iter_mut()
                .filter(|i| !i.advice_only)
                .for_each(|i| turn_advice(i, None, vec![OLD_PNPUTIL.into()]));
        }
        let sum = format!(
            "{} device(s) with a problem code, {} of them worth a finding",
            devs.len(),
            issues.len()
        );
        let miss: Vec<&Device> = devs
            .iter()
            .filter(|d| remedy(d.problem) == Remedy::FindDriver)
            .collect();
        if !miss.is_empty() && self.drivers_excluded().await {
            issues
                .iter_mut()
                .filter(|i| !i.advice_only && i.id.starts_with(NO_DRIVER_ID))
                .for_each(|i| {
                    turn_advice(i, Some(MFR_REC), vec![MFR_STEP.into(), POLICY_OFF.into()])
                });
            issues.push(self.drivers_excluded_finding(&miss));
        }
        let (reg, b) = (self.safe_reg(), self.backup_registry);
        for c in opengl_driver::graphics_cards(&conn) {
            let (lbl, m) = (c.label(), "Checking the graphics cards' OpenGL drivers...");
            log(&tx, 60, m, &format!("OpenGL driver of {lbl}: reg query")).await;
            match opengl_driver::finding(&reg, &self.driver_store, c, "devices", b).await {
                Ok(f) => issues.extend(f),
                Err(w) => {
                    self.not_checked.push(OPENGL_NOT_CHECKED);
                    log(&tx, 60, m, &format!("{lbl}: {w}")).await;
                }
            }
        }
        log(
            &tx,
            70,
            "Checking Vulkan ICD driver manifests...",
            "Khronos Vulkan registry",
        )
        .await;
        match vulkan_driver::findings(&reg, &self.vulkan_env, &conn, "devices", b).await {
            Ok(f) => issues.extend(f),
            Err(w) => {
                self.not_checked.push(vulkan_driver::VULKAN_NOT_CHECKED);
                log(&tx, 72, "Vulkan ICD drivers not checked", &w).await;
            }
        }
        log(
            &tx,
            76,
            "Checking core Windows audio services...",
            "Audiosrv, AudioEndpointBuilder",
        )
        .await;
        let audio = audio_health::service_findings(&*self.runner, "devices").await;
        issues.extend(audio.issues);
        audio
            .unchecked
            .into_iter()
            .for_each(|n| self.not_checked.push(n));
        log(&tx, 85, "Checking the print queue...", "spooler, jobs > 1h").await;
        issues.extend(self.print_queue_finding().await);
        log(&tx, 100, "Device check complete", &sum).await;
        Ok(issues)
    }

    async fn fix(&self, id: &str, _tx: Option<Sender<FixProgress>>) -> Result<String, String> {
        match self.dispatch(id, false).await? {
            Repaired::Changed(m) | Repaired::NothingToRemove(m) => Ok(m),
        }
    }
    async fn repair(
        &self,
        id: &str,
        _tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, crate::utils::error::OpError> {
        self.dispatch(id, true)
            .await
            .map_err(crate::utils::error::OpError::from_message)
    }
}

#[cfg(test)]
#[path = "devices_tests.rs"]
mod tests;
