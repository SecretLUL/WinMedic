mod dism;
/// Windows features whose installation was rolled back, for System
/// Integrity.
pub mod feature_rollback;
/// Windows installation media as the repair source for DISM.
pub mod install_media;
mod sfc;
mod winre;
mod wmi_appx;

#[cfg(test)]
mod tests;

pub use dism::{
    ComponentStoreHealth, StoreReport, last_store_report, pending_dismounts, store_report_in,
};
pub use sfc::{
    SfcOutcome, cbs_unrepaired_corruption, last_sfc_run, scannow_finished, sfc_message, sfc_outcome,
};
pub use winre::winre_enabled;
pub use wmi_appx::{
    APPX_BROKEN, APPX_OFFLINE, AppxPackage, broken_packages, offline_packages, parse_appx_packages,
    wmi_failures,
};

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::service_chain;
use crate::modules::tweaks::device_name;
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleProgress, SERVICING_TIMEOUT, console_lines, dism_finished,
    dism_restart_note, send_progress,
};
use crate::utils::cmd::{CmdOutput, CommandRunner, SystemCommandRunner};
use crate::utils::service::{
    self, EnableError, EnableStartOutcome, SERVICE_DISABLED, SERVICE_RUNNING, SERVICE_STOPPED,
    StartAfterEnable, StartMode,
};
use dism::{
    DISM_CHECK_HEALTH_ARGS, DISM_RESTORE_HEALTH_ARGS, Dismount, MEDIA_TIMEOUT,
    STORE_REPORT_TAIL_BYTES, dism_code, dism_failure, holds_store_report, only_backups_missing,
};
use feature_rollback::Rollback;
use install_media::Media;
use sfc::{CBS_TAIL_BYTES, dism_summary_evidence, read_since, read_tail, sfc_evidence, tail_slice};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;
use winre::{default_cbs_log, default_reagent_xml};
use wmi_appx::{APPX_PACKAGES_SCRIPT, WMI_PROBE_SCRIPT};

// What the window says after a scan that gave a part of this check up (#338).
const STORE_HEALTH_NOT_CHECKED: &str =
    "The component store was not checked for damage: DISM gave no answer.";
const VSS_NOT_CHECKED: &str =
    "Volume Shadow Copy was not checked: Windows did not say how the service starts.";
const CBS_LOG_NOT_CHECKED: &str = "System files (SFC) were not checked: CBS.log could not be read.";
const RECOVERY_NOT_CHECKED: &str =
    "The recovery environment was not checked: its settings file could not be read.";
const WMI_NOT_CHECKED: &str = "WMI was not checked: Windows did not answer the probe.";
const APP_PACKAGES_NOT_CHECKED: &str =
    "The app packages were not checked: Windows did not list them.";

pub struct SystemIntegrityModule {
    runner: Arc<dyn CommandRunner>,
    cbs_log: PathBuf,
    reagent_xml: PathBuf,
    /// Where a Windows ISO to repair from is looked for.
    downloads: Option<PathBuf>,
    /// The setting "Restart services automatically".
    restart_services: bool,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

impl Default for SystemIntegrityModule {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemIntegrityModule {
    pub fn new() -> Self {
        Self::with_runner(Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_runner_and_cbs_log(runner, default_cbs_log())
    }

    /// For tests: read `cbs_log` instead of the machine's own CBS.log.
    pub fn with_runner_and_cbs_log(runner: Arc<dyn CommandRunner>, cbs_log: PathBuf) -> Self {
        Self {
            runner,
            cbs_log,
            reagent_xml: default_reagent_xml(),
            downloads: dirs::download_dir(),
            restart_services: true,
            not_checked: Default::default(),
        }
    }

    /// Whether a repair may start a service: the setting "Restart services
    /// automatically".
    pub fn restarting_services(mut self, allowed: bool) -> Self {
        self.restart_services = allowed;
        self
    }

    /// For tests: read `path` instead of the machine's own ReAgent.xml.
    pub fn with_reagent_xml(mut self, path: PathBuf) -> Self {
        self.reagent_xml = path;
        self
    }

    /// For tests: look for ISOs in `folder` instead of the user's Downloads.
    pub fn with_downloads(mut self, folder: Option<PathBuf>) -> Self {
        self.downloads = folder;
        self
    }

    async fn app_packages(&self) -> Result<Vec<AppxPackage>, String> {
        let out = self
            .runner
            .query_powershell(APPX_PACKAGES_SCRIPT, Duration::from_secs(60))
            .await?;
        if !out.success {
            return Err(format!(
                "Get-AppxPackage failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        Ok(parse_appx_packages(&out.stdout))
    }

    /// The advice for damaged app packages.
    fn broken_packages_issue(&self, broken: &[AppxPackage]) -> Issue {
        Issue::new(
            APPX_BROKEN,
            self.id(),
            format!("{} app package(s) are damaged", broken.len()),
            "System Integrity",
            Severity::Warning,
            RiskScore::Low,
            "Windows reports app packages that are not intact. When one of them is Start, Settings or the Store, it does not open. WinMedic has no repair for this: Windows repairs or resets an app in Settings.",
            broken
                .iter()
                .map(|p| format!("{} ({}): {}", p.name(), p.status, p.install_location))
                .collect::<Vec<_>>()
                .join("\n"),
            "Repair or reset the app in Settings, or reinstall it from the Microsoft Store",
            vec![
                "Open Settings -> Apps -> Installed apps -> the app -> Advanced options"
                    .to_string(),
                "Choose Repair; if the app is still damaged, Reset".to_string(),
                "Or uninstall the app and install it again from the Microsoft Store".to_string(),
            ],
        )
        .with_advice_only()
    }

    /// The advice for app packages on a drive that is not there.
    fn offline_packages_issue(&self, offline: &[AppxPackage]) -> Issue {
        let mut drives: Vec<&str> = offline
            .iter()
            .filter_map(AppxPackage::missing_drive)
            .collect();
        drives.sort_unstable();
        drives.dedup();
        let recommendation = if offline.iter().any(|p| p.missing_drive().is_none()) {
            "Connect the drive these apps are on again".to_string()
        } else if drives.len() == 1 {
            format!("Connect drive {} again", drives[0])
        } else {
            format!("Connect drives {} again", drives.join(", "))
        };
        Issue::new(
            APPX_OFFLINE,
            self.id(),
            format!(
                "{} app(s) are on a drive that is not connected",
                offline.len()
            ),
            "System Integrity",
            Severity::Info,
            RiskScore::Low,
            "Windows reports app packages whose files or data are on a drive that is not there, such as an unplugged external disk. They work again once that drive is connected.",
            offline
                .iter()
                .map(|p| format!("{} ({}): {}", p.name(), p.status, p.install_location))
                .collect::<Vec<_>>()
                .join("\n"),
            recommendation,
            offline
                .iter()
                .map(|p| match p.missing_drive() {
                    Some(drive) => format!("Connect drive {drive}, which holds {}", p.name()),
                    None => format!("Connect the drive that holds the data of {}", p.name()),
                })
                .collect(),
        )
        .with_advice_only()
    }

    /// The feature installations Windows rolled back that no later one
    /// made good, from the ends of the CBS logs.
    async fn feature_rollbacks(&self) -> Vec<Rollback> {
        let logs = feature_rollback::cbs_logs(&self.cbs_log);
        tokio::task::spawn_blocking(move || {
            feature_rollback::rollbacks_in(&logs, feature_rollback::TAIL_BYTES)
        })
        .await
        .unwrap_or_default()
    }

    /// Why the service an installer waits for does not run.
    async fn why_not_running(&self, service: &str) -> (String, String, Vec<String>, Vec<String>) {
        let devices = self.runner.connected_devices().await.unwrap_or_default();
        let chains = service_chain::chains_from_service(&*self.runner, &devices, service)
            .await
            .unwrap_or_default();
        if let Some(chain) = chains.first() {
            let name = device_name(&chain.device);
            let sentences: Vec<String> = chains
                .iter()
                .map(|chain| chain.sentence(&device_name(&chain.device)))
                .collect();
            return (
                format!("The installer waits for {service}. {}", sentences.join(" ")),
                format!("Repair '{name}' first, restart Windows, then install the feature again"),
                vec![format!(
                    "Repair '{name}' with its finding under Tweaks & Policies or Devices & Drivers, then restart Windows"
                )],
                chains.iter().map(service_chain::Chain::details).collect(),
            );
        }
        match service::state(&*self.runner, service).await {
            Ok(Some(SERVICE_RUNNING)) => (
                format!(
                    "The installer waits for {service}, which runs now, so installing the feature again should go through."
                ),
                "Install the feature again".to_string(),
                Vec::new(),
                Vec::new(),
            ),
            _ => (
                format!("The installer waits for {service}, which is not running."),
                format!("Find out why {service} does not start, then install the feature again"),
                vec![format!(
                    "Event Viewer -> Windows Logs -> System: the Service Control Manager's events about {service}"
                )],
                Vec::new(),
            ),
        }
    }

    /// The finding for a rolled-back installation.
    async fn rollback_issue(&self, rollback: &Rollback) -> Issue {
        let entry = feature_rollback::installer(&rollback.guid);
        let what = entry.map_or("a Windows feature", |entry| entry.features);
        let mut details = vec![
            format!(
                "CBS: Failed execution of queue item Installer: {} ({}) with HRESULT {}, then CBS_E_INSTALLERS_FAILED (0x800f0922)",
                rollback.installer, rollback.guid, rollback.hresult
            ),
            format!("At: {}", rollback.at),
        ];
        if !rollback.components.is_empty() {
            details.push(format!("Components: {}", rollback.components.join(", ")));
        }
        let (cause, recommendation, mut steps) = match entry {
            Some(entry) => {
                details.push(format!("Waits for: {}", entry.service));
                let (cause, recommendation, steps, chains) =
                    self.why_not_running(entry.service).await;
                details.extend(chains);
                (cause, recommendation, steps)
            }
            None => (
                "WinMedic does not know what this installer waits for.".to_string(),
                "Install the feature again; if it is rolled back again, look up the installer's error"
                    .to_string(),
                Vec::new(),
            ),
        };
        steps.push(
            "Install the feature again: Settings -> System -> Optional features -> More Windows features"
                .to_string(),
        );
        let id: String = rollback
            .guid
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .map(|c| if c == '-' { '_' } else { c })
            .collect();
        Issue::new(
            format!("sys_feature_rolled_back_{id}"),
            self.id(),
            format!("Installing {what} was rolled back"),
            "System Integrity",
            Severity::Warning,
            RiskScore::Low,
            format!(
                "On {} Windows rolled back installing {what}: its {} failed with {}. {cause}",
                rollback.at, rollback.installer, rollback.hresult
            ),
            details.join("\n"),
            recommendation,
            steps,
        )
        .with_advice_only()
    }

    /// DISM's last report when the end of CBS.log holds none.
    async fn archived_store_report(&self) -> Option<StoreReport> {
        let mut logs = feature_rollback::cbs_logs(&self.cbs_log);
        logs.reverse();
        tokio::task::spawn_blocking(move || store_report_in(&logs))
            .await
            .ok()
            .flatten()
    }

    fn cbs_log_len(&self) -> u64 {
        std::fs::metadata(&self.cbs_log).map_or(0, |m| m.len())
    }

    /// How many backup copies DISM left unrepaired, if that is all its run
    /// left: from the report the run added to CBS.log after `before` bytes.
    fn only_backups_left_since(&self, before: u64) -> Option<u32> {
        let report = last_store_report(&read_since(&self.cbs_log, before).ok()?)?;
        report.only_backups_left().then_some(report.missing_backups)
    }

    /// `DISM /RestoreHealth` from Windows installation media, for when
    /// Windows Update could not deliver the files.
    async fn restore_health_from_media(
        &self,
        first_run: &CmdOutput,
        log_tx: Option<Sender<String>>,
    ) -> Result<String, String> {
        if let Some(tx) = &log_tx {
            let _ = tx
                .send(format!(
                    "Windows Update could not deliver the files ({}). Looking for a Windows ISO in Downloads and on inserted media...",
                    dism_failure(first_run)
                ))
                .await;
        }
        // Pin `Downloads` and each candidate `.iso` without `FILE_SHARE_DELETE`
        // across elevated `Get-DiskImage` / `Mount-DiskImage` / `Dismount-DiskImage`
        // so an unprivileged user cannot swap `Downloads` or an ISO for a
        // junction/symlink to `\??\UNC\...` between discovery and mount.
        let pinned_isos = self
            .downloads
            .as_deref()
            .map(install_media::pin_isos_in)
            .unwrap_or_default();
        let isos = pinned_isos.paths();
        // Which ISOs are mounted already: gate on `out.success` so a failed
        // probe never yields an empty list that would dismount user-premounted ISOs.
        let attached_before = if isos.is_empty() {
            Vec::new()
        } else {
            match self
                .runner
                .run_powershell(&install_media::attached_script(isos), MEDIA_TIMEOUT)
                .await
            {
                Ok(out) if out.success => install_media::attached(&out.stdout),
                // Unknown: unmount nothing the search does not explicitly mount.
                Ok(_) | Err(_) => isos.iter().map(|p| p.display().to_string()).collect(),
            }
        };
        let mut mounted = Dismount {
            runner: self.runner.clone(),
            isos: isos
                .iter()
                .map(|p| p.display().to_string())
                .filter(|iso| !attached_before.iter().any(|a| a.eq_ignore_ascii_case(iso)))
                .collect(),
        };
        let found = match self
            .runner
            .run_powershell(&install_media::find_script(isos), MEDIA_TIMEOUT)
            .await
        {
            Ok(found) if found.success => found,
            Ok(found) => {
                // PowerShell exited non-zero: dismount any ISO that may have
                // been mounted before failure and report the real error.
                let mut partial = Media::parse(&found.stdout);
                partial.retain_mounted_from(isos);
                for iso in partial.mounted {
                    if !mounted.isos.iter().any(|m| m.eq_ignore_ascii_case(&iso)) {
                        mounted.isos.push(iso);
                    }
                }
                mounted.now().await;
                drop(pinned_isos);
                let detail = found
                    .stderr
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .unwrap_or("PowerShell reported no detail");
                return Err(format!(
                    "Could not inspect Windows installation media (exit code {:?}): {detail}",
                    found.exit_code
                ));
            }
            Err(err) => {
                mounted.now().await;
                drop(pinned_isos);
                return Err(err);
            }
        };
        let mut media = Media::parse(&found.stdout);
        media.retain_mounted_from(isos);
        mounted.isos = media.mounted.clone();
        if let Some(tx) = &log_tx {
            for failure in &media.failed {
                let _ = tx.send(format!("Not usable: {failure}")).await;
            }
        }

        let result = self.repair_from(&media, first_run, log_tx).await;
        mounted.now().await;
        drop(pinned_isos);
        result
    }

    async fn repair_from(
        &self,
        media: &Media,
        first_run: &CmdOutput,
        log_tx: Option<Sender<String>>,
    ) -> Result<String, String> {
        let (iso, page) = media.windows.as_ref().map_or(
            (
                "a Windows ISO of this PC's edition".to_string(),
                "windows11",
            ),
            |w| (w.iso_to_get(), w.download_page()),
        );
        let download = format!(
            "Save {iso} from microsoft.com/software-download/{page} in your Downloads folder, then run this repair again."
        );
        let Some(image) = media.best() else {
            let found = if media.images.is_empty() {
                String::new()
            } else {
                " The Windows installation media found holds no image of this PC's edition."
                    .to_string()
            };
            return Err(format!(
                "Windows Update could not deliver the files DISM needs (error {}).{found} {download}",
                dism_code(first_run.exit_code.unwrap_or_default())
            ));
        };

        let origin = media.origin(image);
        if let Some(tx) = &log_tx {
            let _ = tx
                .send(format!(
                    "Repairing from {origin}: image {} ({}, {}, {})",
                    image.index, image.edition, image.version, image.languages
                ))
                .await;
        }
        let source = image.dism_source();
        let mut args = DISM_RESTORE_HEALTH_ARGS.to_vec();
        args.extend([source.as_str(), "/LimitAccess"]);
        let before = self.cbs_log_len();
        let out = self
            .runner
            .run_streaming("dism.exe", &args, log_tx, SERVICING_TIMEOUT)
            .await?;
        if dism_finished(&out) {
            Ok(format!(
                "DISM repaired the component store from {origin}; Windows Update could not deliver the files.{}",
                dism_restart_note(&out)
            ))
        } else if install_media::source_missing(&out) {
            match self.only_backups_left_since(before) {
                Some(count) => Ok(format!(
                    "DISM repaired what it could from {origin}. {}",
                    only_backups_missing(count)
                )),
                None => Err(format!(
                    "{origin} does not hold the damaged files' versions either. A repair install from it replaces them and keeps apps and files: open {origin} and run setup.exe."
                )),
            }
        } else {
            Err(format!(
                "DISM could not repair from {origin}: {}",
                dism_failure(&out)
            ))
        }
    }

    fn winre_state(&self) -> Option<bool> {
        let bytes = std::fs::read(&self.reagent_xml).ok()?;
        winre_enabled(&String::from_utf8_lossy(&bytes))
    }

    async fn read_cbs_tail(&self) -> Result<String, String> {
        let cbs_path = self.cbs_log.clone();
        tokio::task::spawn_blocking(move || {
            read_tail(&cbs_path, STORE_REPORT_TAIL_BYTES).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|res| res)
    }

    async fn run_dism_check_health(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Result<CmdOutput, String> {
        send_progress(
            progress_tx,
            self.id(),
            15,
            "Checking the component store (DISM CheckHealth, ~45s)...",
            Some("Running DISM /Online /Cleanup-Image /CheckHealth..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        self.runner
            .run("dism.exe", DISM_CHECK_HEALTH_ARGS, Duration::from_secs(45))
            .await
    }

    /// Evaluate DISM CheckHealth against the already-read 8 MB CBS.log tail,
    /// returning any DISM finding and the count of missing-only backups (so
    /// [`Self::scan_cbs_logs`] skips redundant DISM summary evidence).
    async fn evaluate_dism_health(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
        dism_check: Result<CmdOutput, String>,
        cbs_end: Option<&str>,
    ) -> (Option<Issue>, Option<u32>) {
        let repairable = dism_check.as_ref().is_ok_and(|output| {
            ComponentStoreHealth::from_dism(output) == ComponentStoreHealth::Repairable
        });
        let report = match cbs_end.filter(|end| holds_store_report(end)) {
            Some(end) => last_store_report(end),
            None if repairable => self.archived_store_report().await,
            None => None,
        };
        let missing_backups = report
            .filter(StoreReport::only_backups_left)
            .map(|report| report.missing_backups);

        let issue = match dism_check {
            Ok(output) => match ComponentStoreHealth::from_dism(&output) {
                ComponentStoreHealth::Repairable if missing_backups.is_some() => {
                    send_progress(
                        progress_tx,
                        self.id(),
                        35,
                        "DISM component store is intact",
                        Some(&format!(
                            "DISM CheckHealth: repairable, but its last report lists only missing backup copies. {}",
                            only_backups_missing(missing_backups.unwrap_or_default())
                        )),
                    )
                    .await;
                    None
                }
                ComponentStoreHealth::Repairable => Some(
                    Issue::new(
                        "sys_dism_corrupt",
                        self.id(),
                        "Windows component store is corrupted",
                        "System Integrity",
                        Severity::Critical,
                        RiskScore::Low,
                        "The Windows component store (WinSxS) holds corrupted or inconsistent packages. This causes update and system failures.",
                        output.stdout.clone(),
                        "Repair automatically via DISM /Online /Cleanup-Image /RestoreHealth",
                        vec![
                            "Run DISM RestoreHealth with Windows Update as the repair source"
                                .to_string(),
                            "If Windows Update cannot deliver the files: repair from a Windows ISO in Downloads, or from an inserted installation USB stick or DVD"
                                .to_string(),
                        ],
                    )
                    .with_benefit(RepairBenefit::SystemFiles)
                    .with_pace(RepairPace::Long),
                ),
                ComponentStoreHealth::NotRepairable => Some(
                    Issue::new(
                        "sys_dism_unrepairable",
                        self.id(),
                        "Windows component store cannot be repaired",
                        "System Integrity",
                        Severity::Critical,
                        RiskScore::High,
                        "DISM reports that the component store is damaged beyond what it can repair. Updates and feature changes will keep failing. A repair install of Windows replaces the system files while keeping installed apps and personal files.",
                        output.stdout.clone(),
                        "Run a Windows repair install that keeps apps and files",
                        vec![
                            "Windows 11: Settings > System > Recovery > 'Fix problems using Windows Update'"
                                .to_string(),
                            "Otherwise: mount a Windows ISO of the same edition and run setup.exe, choosing 'Keep personal files and apps'"
                                .to_string(),
                        ],
                    )
                    .with_advice_only(),
                ),
                ComponentStoreHealth::Healthy => {
                    send_progress(
                        progress_tx,
                        self.id(),
                        35,
                        "DISM component store is intact",
                        Some("DISM CheckHealth: no corruption found in the component store."),
                    )
                    .await;
                    None
                }
                ComponentStoreHealth::Unknown(reason) => {
                    self.not_checked.push(STORE_HEALTH_NOT_CHECKED);
                    send_progress(
                        progress_tx,
                        self.id(),
                        35,
                        "DISM check skipped",
                        Some(&format!("DISM CheckHealth gave no verdict: {reason}")),
                    )
                    .await;
                    None
                }
            },
            Err(e) => {
                self.not_checked.push(STORE_HEALTH_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    35,
                    "DISM check skipped (insufficient privileges)",
                    Some(&e),
                )
                .await;
                None
            }
        };

        (issue, missing_backups)
    }

    async fn scan_vss_service(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            55,
            "Checking Volume Shadow Copy & VSS services...",
            Some("Querying the VSS and swprv service status..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        match service::start_type(&*self.runner, "vss").await {
            Ok(Some(SERVICE_DISABLED)) => {
                let mut steps = vec!["sc config vss start= demand".to_string()];
                if self.restart_services {
                    steps.push("net start vss".to_string());
                }
                Some(
                    Issue::new(
                        "sys_vss_disabled",
                        self.id(),
                        "Volume Shadow Copy service (VSS) is disabled",
                        "System Integrity",
                        Severity::Warning,
                        RiskScore::Low,
                        "The VSS service is disabled, so Windows can create neither system restore points nor consistent backups.",
                        "sc qc vss: START_TYPE 4 (DISABLED)",
                        "Reset the VSS service start type to 'Manual/Demand' and enable the service",
                        steps,
                    )
                    .with_benefit(RepairBenefit::Recovery),
                )
            }
            Ok(Some(_)) => {
                send_progress(
                    progress_tx,
                    self.id(),
                    70,
                    "VSS service ready",
                    Some("VSS service status: ready for restore points."),
                )
                .await;
                None
            }
            Ok(None) | Err(_) => {
                self.not_checked.push(VSS_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    70,
                    "VSS service state unknown",
                    Some("sc qc vss reported no start type; the VSS check was skipped."),
                )
                .await;
                None
            }
        }
    }

    async fn scan_cbs_logs(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
        cbs_read: &Result<String, String>,
        missing_backups: Option<u32>,
    ) -> Option<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            85,
            "Checking the CBS system logs for integrity errors...",
            Some("Inspecting CBS.log..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        match cbs_read {
            Ok(end) => {
                let tail = tail_slice(end, CBS_TAIL_BYTES as usize);
                let sfc_run = last_sfc_run(end).unwrap_or(tail);
                let mut evidence = sfc_evidence(sfc_run);
                if missing_backups.is_none() {
                    evidence.extend(dism_summary_evidence(tail));
                }
                if !evidence.is_empty() {
                    let evidence = evidence.join("\n");
                    Some(
                        Issue::new(
                            "sys_sfc_corrupt",
                            self.id(),
                            "System files show integrity violations (CBS)",
                            "System Integrity",
                            Severity::Warning,
                            RiskScore::Low,
                            "The Windows CBS logs report integrity errors on protected system files.",
                            format!("Found in CBS.log:\n{evidence}"),
                            "Run SFC /scannow to restore system files from the local component store",
                            vec![
                                "Run sfc /scannow in the background and repair damaged system files"
                                    .to_string(),
                            ],
                        )
                        .with_benefit(RepairBenefit::SystemFiles)
                        .with_pace(RepairPace::Long),
                    )
                } else {
                    send_progress(
                        progress_tx,
                        self.id(),
                        95,
                        "CBS logs unremarkable",
                        Some("No critical CBS integrity violations reported."),
                    )
                    .await;
                    None
                }
            }
            Err(err) => {
                self.not_checked.push(CBS_LOG_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    95,
                    "CBS logs not checked",
                    Some(&format!("CBS.log could not be read: {err}")),
                )
                .await;
                None
            }
        }
    }

    async fn scan_feature_rollbacks(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            96,
            "Checking for feature installations Windows rolled back...",
            Some("CBS.log and CbsPersist logs: failed advanced installers"),
        )
        .await;
        let mut issues = Vec::new();
        for rollback in self.feature_rollbacks().await {
            issues.push(self.rollback_issue(&rollback).await);
        }
        issues
    }

    async fn scan_winre(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Option<Issue> {
        match self.winre_state() {
            Some(false) => Some(
                Issue::new(
                    "sys_winre_disabled",
                    self.id(),
                    "The Windows Recovery Environment is switched off",
                    "System Integrity",
                    Severity::Warning,
                    RiskScore::Medium,
                    "When Windows no longer starts, the recovery environment is what offers Startup Repair, Safe Mode, System Restore and resetting the PC. With it switched off, a PC that fails to boot leaves only a reinstall from a USB stick.",
                    format!("{}: InstallState 0", self.reagent_xml.display()),
                    "Switch the recovery environment back on (reagentc /enable)",
                    vec!["reagentc /enable".to_string()],
                )
                .with_benefit(RepairBenefit::Recovery),
            ),
            Some(true) => {
                send_progress(
                    progress_tx,
                    self.id(),
                    92,
                    "Recovery environment enabled",
                    Some("The Windows Recovery Environment is enabled."),
                )
                .await;
                None
            }
            None => {
                self.not_checked.push(RECOVERY_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    92,
                    "Recovery environment not checked",
                    Some("ReAgent.xml could not be read; the recovery environment was not checked."),
                )
                .await;
                None
            }
        }
    }

    async fn scan_wmi(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Option<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            95,
            "Checking that WMI answers...",
            Some("Querying the WMI classes WinMedic itself relies on..."),
        )
        .await;
        match self
            .runner
            .query_powershell(WMI_PROBE_SCRIPT, Duration::from_secs(30))
            .await
        {
            Ok(out) => match wmi_failures(&out.stdout) {
                Some(failures) if !failures.is_empty() => Some(
                    Issue::new(
                        "sys_wmi_broken",
                        self.id(),
                        "WMI does not answer",
                        "System Integrity",
                        Severity::Critical,
                        RiskScore::Medium,
                        "Windows Management Instrumentation fails basic queries. System information, device and driver tools, many installers and several of WinMedic's own checks depend on it. If the Tweaks & Policies check reports the WMI service disabled, repair that first.",
                        failures.join("\n"),
                        "Salvage the WMI repository (winmgmt /salvagerepository)",
                        vec!["winmgmt /salvagerepository".to_string()],
                    )
                    .with_benefit(RepairBenefit::WindowsParts),
                ),
                Some(_) => {
                    send_progress(
                        progress_tx,
                        self.id(),
                        98,
                        "WMI answers",
                        Some("Every probed WMI class answered."),
                    )
                    .await;
                    None
                }
                None => {
                    self.not_checked.push(WMI_NOT_CHECKED);
                    send_progress(
                        progress_tx,
                        self.id(),
                        98,
                        "WMI not checked",
                        Some("The WMI probe returned no class verdict."),
                    )
                    .await;
                    None
                }
            },
            Err(err) => {
                self.not_checked.push(WMI_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    98,
                    "WMI not checked",
                    Some(&format!("The WMI probe failed: {err}")),
                )
                .await;
                None
            }
        }
    }

    async fn scan_app_packages(&self, progress_tx: &Option<Sender<ModuleProgress>>) -> Vec<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            99,
            "Checking the app packages...",
            Some("Get-AppxPackage: Start, Settings, the Store and every other app"),
        )
        .await;
        let mut issues = Vec::new();
        match self.app_packages().await {
            Ok(packages) => {
                let offline = offline_packages(&packages);
                if !offline.is_empty() {
                    issues.push(self.offline_packages_issue(&offline));
                }
                let broken = broken_packages(packages);
                if !broken.is_empty() {
                    issues.push(self.broken_packages_issue(&broken));
                }
            }
            Err(err) => {
                self.not_checked.push(APP_PACKAGES_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    99,
                    "App packages not checked",
                    Some(&err),
                )
                .await;
            }
        }
        issues
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for SystemIntegrityModule {
    fn id(&self) -> &'static str {
        "system_integrity"
    }

    fn name(&self) -> &'static str {
        "System Integrity (DISM / SFC / VSS)"
    }

    fn description(&self) -> &'static str {
        "Checks the component store (DISM), system files (SFC), Volume Shadow Copy, the recovery environment, WMI and the app packages of Start, Settings and the Store"
    }

    fn icon(&self) -> &'static str {
        "[SYS]"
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

        // 1. DISM CheckHealth
        let dism_check = self.run_dism_check_health(&progress_tx).await;

        // Read the 8 MB CBS.log tail once on a blocking thread and reuse it for
        // both DISM's report and SFC's last run.
        let cbs_read = self.read_cbs_tail().await;

        let (dism_issue, missing_backups) = self
            .evaluate_dism_health(&progress_tx, dism_check, cbs_read.as_deref().ok())
            .await;
        if let Some(issue) = dism_issue {
            issues.push(issue);
        }

        // 2. VSS Service Status
        if let Some(issue) = self.scan_vss_service(&progress_tx).await {
            issues.push(issue);
        }

        // 3. CBS Logs Inspection (reusing the already-read 8 MB tail)
        if let Some(issue) = self
            .scan_cbs_logs(&progress_tx, &cbs_read, missing_backups)
            .await
        {
            issues.push(issue);
        }

        // 4. Feature installations Windows rolled back
        issues.extend(self.scan_feature_rollbacks(&progress_tx).await);

        // 5. Windows Recovery Environment
        if let Some(issue) = self.scan_winre(&progress_tx).await {
            issues.push(issue);
        }

        // 6. WMI
        if let Some(issue) = self.scan_wmi(&progress_tx).await {
            issues.push(issue);
        }

        // 7. App packages
        issues.extend(self.scan_app_packages(&progress_tx).await);

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "System integrity check complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let log_tx = console_lines(issue_id, progress_tx.as_ref());

        match issue_id {
            "sys_dism_corrupt" => {
                let before = self.cbs_log_len();
                let out = self
                    .runner
                    .run_streaming(
                        "dism.exe",
                        DISM_RESTORE_HEALTH_ARGS,
                        log_tx.clone(),
                        SERVICING_TIMEOUT,
                    )
                    .await?;
                if dism_finished(&out) {
                    Ok(format!(
                        "DISM /RestoreHealth completed successfully. Component store repaired.{}",
                        dism_restart_note(&out)
                    ))
                } else if install_media::source_missing(&out) {
                    match self.only_backups_left_since(before) {
                        Some(count) => Ok(only_backups_missing(count)),
                        None => self.restore_health_from_media(&out, log_tx).await,
                    }
                } else {
                    Err(format!("DISM repair failed with {}", dism_failure(&out)))
                }
            }
            "sys_vss_disabled" => {
                let outcome = service::enable_service(
                    &*self.runner,
                    "vss",
                    StartMode::Demand,
                    StartAfterEnable::IfAllowed(self.restart_services),
                )
                .await
                .map_err(|err| match err {
                    EnableError::ConfigFailed(e) | EnableError::ReadbackFailed(e) => e,
                    EnableError::StillDisabled => "Windows accepted the change but VSS is still disabled - a group policy may enforce it".to_string(),
                    EnableError::ServiceMissing => "Windows accepted the change for VSS, but its start type could not be verified (service not found)".to_string(),
                })?;

                Ok(match outcome.start {
                    EnableStartOutcome::SkippedByPolicy | EnableStartOutcome::NotRequested => {
                        "Volume Shadow Copy (VSS) service set to start on demand. Starting it was skipped because 'Restart services automatically' is off in the settings."
                            .to_string()
                    }
                    EnableStartOutcome::Running(_) => {
                        "Volume Shadow Copy (VSS) service set to start on demand and started."
                            .to_string()
                    }
                    EnableStartOutcome::NotRunning(state) => format!(
                        "Volume Shadow Copy (VSS) service set to start on demand, but it did not start ({}). Windows starts VSS on demand when a shadow copy is requested.",
                        match state {
                            Some(SERVICE_STOPPED) => "it is stopped".to_string(),
                            Some(other) => format!("state {other}"),
                            None => "its state is unknown".to_string(),
                        }
                    ),
                    EnableStartOutcome::StateUnverified(e) => format!(
                        "Volume Shadow Copy (VSS) service set to start on demand; whether it started could not be checked: {e}"
                    ),
                })
            }
            "sys_winre_disabled" => {
                let out = self
                    .runner
                    .run("reagentc.exe", &["/enable"], Duration::from_secs(120))
                    .await?;
                if self.winre_state() == Some(true) {
                    return Ok("The Windows Recovery Environment is enabled again.".to_string());
                }
                Err(format!(
                    "reagentc /enable did not enable it (exit code {:?}): {}. Its image, Winre.wim, is usually missing then; a repair install of Windows puts it back.",
                    out.exit_code,
                    out.stdout
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .unwrap_or("")
                ))
            }
            "sys_wmi_broken" => {
                let _ = self
                    .runner
                    .run(
                        "winmgmt.exe",
                        &["/salvagerepository"],
                        Duration::from_secs(300),
                    )
                    .await?;
                let probe = self
                    .runner
                    .query_powershell(WMI_PROBE_SCRIPT, Duration::from_secs(30))
                    .await?;
                match wmi_failures(&probe.stdout) {
                    Some(failures) if failures.is_empty() => {
                        Ok("WMI answers again after salvaging its repository.".to_string())
                    }
                    _ => Err(
                        "WMI still fails after salvaging its repository. 'winmgmt /resetrepository' rebuilds it from scratch but drops every third-party WMI registration; a repair install of Windows is the safer next step."
                            .to_string(),
                    ),
                }
            }
            "sys_sfc_corrupt" => {
                let before = self.cbs_log_len();
                let out = self
                    .runner
                    .run_streaming("sfc.exe", &["/scannow"], log_tx, SERVICING_TIMEOUT)
                    .await?;
                let cbs_path = self.cbs_log.clone();
                let run_log = tokio::task::spawn_blocking(move || {
                    read_since(&cbs_path, before).unwrap_or_default()
                })
                .await
                .unwrap_or_default();
                match sfc_outcome(&run_log) {
                    SfcOutcome::Intact { .. } if !scannow_finished(&run_log) => Err(format!(
                        "SFC stopped before it had checked every file (exit code {:?}): {}",
                        out.exit_code,
                        sfc_message(&out.stdout)
                    )),
                    SfcOutcome::Intact { repaired } if repaired.is_empty() => Ok(
                        "SFC checked every protected system file and left none damaged."
                            .to_string(),
                    ),
                    SfcOutcome::Intact { repaired } => Ok(format!(
                        "SFC repaired {} damaged system file(s): {}.",
                        repaired.len(),
                        repaired
                            .iter()
                            .map(|path| path.rsplit('\\').next().unwrap_or(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
                    SfcOutcome::Unrepaired(evidence) => Err(format!(
                        "SFC could not repair every damaged file. Repair the component store first (DISM /RestoreHealth), then run SFC again.\n{evidence}"
                    )),
                    SfcOutcome::NotRun => Err(format!(
                        "SFC checked no files (exit code {:?}): {}",
                        out.exit_code,
                        sfc_message(&out.stdout)
                    )),
                }
            }
            _ => Err(format!("Unknown issue ID: {}", issue_id)),
        }
    }
}
