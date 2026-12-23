//! Whether the clock is right, and whether Windows has really been restarted
//! lately.
//!
//! Both fail quietly. A clock that is minutes off breaks authenticator codes
//! and hours off breaks every HTTPS connection, with errors that name
//! certificates rather than time. And a Windows that "shuts down" every
//! evening can still have been running for weeks: Fast Startup hibernates
//! the running system instead of ending it, and sleep does not end it either.

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CmdOutput, CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    self, BackupSpec, RegData, RegKeyValues, RegView, RegistryStore, SafeRegistry,
    WindowsRegistryStore,
};
use crate::utils::service::{
    self, EnsureRunningError, EnsureRunningOptions, RestartPolicy, StartPoll,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// The server Windows itself synchronises with when it is not in a domain.
const TIME_SERVER: &str = "time.windows.com";

/// Off by a minute, codes from authenticator apps stop being accepted.
/// Ordinary drift between two synchronisations stays well below it.
const CLOCK_WARNING_SECS: f64 = 60.0;

/// Off by an hour, sign-ins and certificate checks start to fail.
const CLOCK_CRITICAL_SECS: f64 = 3600.0;

/// Running this long without a restart is worth a finding.
const RESTART_OVERDUE_DAYS: u64 = 14;

/// The finding for Windows running [`RESTART_OVERDUE_DAYS`] or longer. With
/// Fast Startup on (and not forced by policy) it is a warning whose repair
/// turns Fast Startup off; with it off or policy-forced, information and
/// advice: only the user can restart.
pub const RESTART_OVERDUE: &str = "restart_overdue";

const SESSION_POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";
const POWER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Power";
/// "Require use of fast startup" (WinInit.admx): 1 forces it on, anything
/// else leaves the local setting in charge.
const FAST_STARTUP_POLICY_KEY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System";

/// What a `w32tm /resync` that failed said about it: its last line, which
/// is where w32tm puts the reason ("Folgender Fehler ist aufgetreten:
/// Zugriff verweigert (0x80070005)"), with the exit code. `None` when it
/// succeeded.
fn resync_failure(resync: &Result<CmdOutput, String>) -> Option<String> {
    match resync {
        Ok(out) if out.success => None,
        Ok(out) => {
            let code = out.exit_code.map_or_else(
                || "no exit code".to_string(),
                |code| format!("exit code {code}"),
            );
            let said = out
                .stdout
                .lines()
                .chain(out.stderr.lines())
                .map(str::trim)
                .rfind(|line| !line.is_empty());
            Some(match said {
                Some(line) => format!("{line} ({code})"),
                None => format!("nothing ({code})"),
            })
        }
        Err(e) => Some(e.clone()),
    }
}

/// The clock offset in seconds from `w32tm /stripchart ... /dataonly`.
///
/// The sample line is `19:23:06, +02.2742473s`: positive when this clock is
/// behind the server. The header lines are in the display language, and so
/// is the failure (`19:23:06, Fehler: 0x800705B4`), which is why only a
/// number followed by `s` counts as a measurement.
pub fn parse_stripchart_offset(output: &str) -> Option<f64> {
    output.lines().rev().find_map(|line| {
        let (_, sample) = line.rsplit_once(", ")?;
        sample.trim().strip_suffix('s')?.parse().ok()
    })
}

/// `3 min 12 s`, `2 h 5 min`, `3 days 4 h`.
fn describe_duration(secs: f64) -> String {
    let secs = secs.abs();
    if secs < 60.0 {
        return format!("{secs:.1} s");
    }
    let whole = secs.round() as u64;
    let (days, hours, mins, rest) = (
        whole / 86_400,
        whole % 86_400 / 3600,
        whole % 3600 / 60,
        whole % 60,
    );
    if days > 0 {
        let unit = if days == 1 { "day" } else { "days" };
        format!("{days} {unit} {hours} h")
    } else if hours > 0 {
        format!("{hours} h {mins} min")
    } else {
        format!("{mins} min {rest} s")
    }
}

/// What decides whether "Shut down" really ends Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastStartup {
    /// `HiberbootEnabled` under Session Manager\Power: the Control Panel
    /// switch "Turn on fast startup".
    pub setting: Option<u64>,
    /// `HiberbootEnabled` set by group policy.
    pub policy: Option<u64>,
    /// `HibernateEnabled`, else `HibernateEnabledDefault`. Fast Startup is a
    /// hibernation, so without one there is no other.
    pub hibernation: Option<u64>,
}

impl FastStartup {
    pub fn from_registry(
        session_power: &[RegKeyValues],
        power: &[RegKeyValues],
        policy: &[RegKeyValues],
    ) -> Self {
        let number = |keys: &[RegKeyValues], key: &str, name: &str| {
            registry::find(keys, key, name).and_then(|v| v.number())
        };
        Self {
            setting: number(session_power, SESSION_POWER_KEY, "HiberbootEnabled"),
            policy: number(policy, FAST_STARTUP_POLICY_KEY, "HiberbootEnabled"),
            hibernation: number(power, POWER_KEY, "HibernateEnabled")
                .or_else(|| number(power, POWER_KEY, "HibernateEnabledDefault")),
        }
    }

    pub fn active(&self) -> bool {
        (self.policy == Some(1) || self.setting == Some(1)) && self.hibernation.unwrap_or(1) == 1
    }

    fn describe(&self) -> String {
        let show = |v: Option<u64>| v.map_or("not set".to_string(), |v| v.to_string());
        format!(
            "HiberbootEnabled: {}\nHiberbootEnabled (policy): {}\nHibernateEnabled: {}",
            show(self.setting),
            show(self.policy),
            show(self.hibernation)
        )
    }
}

/// How long Windows has been running since it last really started, or `None`
/// when that cannot be read.
pub type UptimeSource = Arc<dyn Fn() -> Option<Duration> + Send + Sync>;

/// `GetTickCount64`, which keeps counting through sleep and hibernation - and
/// so through a Fast Startup "shutdown" - just like Task Manager's uptime.
///
/// `sysinfo` 0.40 returns a `Result` here. On Windows it is always `Ok`; an
/// error is "not known", never an uptime of zero, which would read as a
/// Windows that has just started.
fn real_uptime() -> UptimeSource {
    Arc::new(|| sysinfo::System::uptime().ok().map(Duration::from_secs))
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check finished.
const CLOCK_NOT_CHECKED: &str = "The clock was not checked: the time server did not answer.";
const RESTART_NOT_CHECKED: &str =
    "The last restart was not checked: Windows did not say how long it has been running.";

pub struct ClockRestartModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    uptime: UptimeSource,
    backup_dir: PathBuf,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

impl ClockRestartModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(registry)
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            config,
            runner,
            registry,
            uptime: real_uptime(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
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
            .with_auto_backup(self.config.auto_backup_registry)
    }

    /// For tests: an uptime other than the machine's own.
    pub fn with_uptime(mut self, uptime: UptimeSource) -> Self {
        self.uptime = uptime;
        self
    }

    /// For tests: write registry backups into an explicit temporary folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// The clock offset against [`TIME_SERVER`], or `None` when the server
    /// did not answer. Asks the server directly, so it works while the time
    /// service is stopped.
    async fn clock_offset(&self) -> Result<Option<f64>, String> {
        let computer = format!("/computer:{TIME_SERVER}");
        let out = self
            .runner
            .run(
                "w32tm.exe",
                &["/stripchart", &computer, "/samples:1", "/dataonly"],
                Duration::from_secs(20),
            )
            .await?;
        Ok(parse_stripchart_offset(&out.stdout))
    }

    async fn fast_startup(&self) -> Result<FastStartup, String> {
        let safe = self.safe_registry();
        let read = |key: &'static str| {
            let safe = safe.clone();
            async move {
                safe.query_key(key, RegView::Default, false)
                    .await
                    .map(Option::unwrap_or_default)
                    .map_err(|e| e.to_string())
            }
        };
        Ok(FastStartup::from_registry(
            &read(SESSION_POWER_KEY).await?,
            &read(POWER_KEY).await?,
            &read(FAST_STARTUP_POLICY_KEY).await?,
        ))
    }

    async fn fix_clock(&self) -> Result<String, String> {
        let policy = if self.config.auto_restart_services {
            RestartPolicy::AllowStart
        } else {
            RestartPolicy::AllowOnlyIfAlreadyRunning
        };
        if let Err(err) = service::ensure_running(
            &*self.runner,
            "W32Time",
            EnsureRunningOptions {
                policy,
                poll: StartPoll::WAIT_RUNNING,
            },
        )
        .await
        {
            return Err(match err {
                EnsureRunningError::Disabled => {
                    "The Windows Time service (W32Time) is disabled, so Windows cannot set its clock. Nothing was changed; re-enable the service first (the Tweaks & Policies check reports it)."
                        .to_string()
                }
                EnsureRunningError::NotInstalled => {
                    "The Windows Time service (W32Time) is not installed on this system. Nothing was changed."
                        .to_string()
                }
                EnsureRunningError::RestartDisallowed => {
                    "Skipped: setting the clock needs the Windows Time service (W32Time), which is stopped, and 'Restart services automatically' is off in the settings. Nothing was changed."
                        .to_string()
                }
                EnsureRunningError::QueryFailed(e)
                | EnsureRunningError::StartCommandError(e)
                | EnsureRunningError::VerifyFailed(e) => e,
                EnsureRunningError::Disappeared => {
                    "Attempted to start the Windows Time service (W32Time), but the service could not be found."
                        .to_string()
                }
                EnsureRunningError::DidNotStart {
                    status,
                    start_output,
                } => {
                    let detail = service::format_start_output_detail(&start_output);
                    format!(
                        "The Windows Time service (W32Time) did not start (STATE {}, WIN32_EXIT_CODE {}){detail}.",
                        status.state, status.exit_code
                    )
                }
            });
        }
        // Waits for the synchronisation unless /nowait is given.
        let resync = self
            .runner
            .run("w32tm.exe", &["/resync", "/force"], Duration::from_secs(60))
            .await;
        // What w32tm itself said when it failed. It was thrown away, and a
        // clock still off was always explained as "Windows may refuse to move
        // the clock that far": a guess, whatever the reason had been.
        let refused = resync_failure(&resync);

        match (self.clock_offset().await?, refused) {
            (Some(offset), _) if offset.abs() < CLOCK_WARNING_SECS => Ok(format!(
                "The clock was synchronised with {TIME_SERVER} and is now off by {}. If it shows the wrong hour, the time zone is wrong: Settings -> Time & language.",
                describe_duration(offset)
            )),
            (Some(offset), Some(reason)) => Err(format!(
                "Windows did not synchronise the clock, which is still off by {}. w32tm /resync said: {reason}",
                describe_duration(offset)
            )),
            (Some(offset), None) => Err(format!(
                "The clock was asked to synchronise but is still off by {}. Windows may refuse to move the clock that far in one step: set the date and time once by hand under Settings -> Time & language, then run the repair again.",
                describe_duration(offset)
            )),
            (None, Some(reason)) => Err(format!(
                "Windows did not synchronise the clock (w32tm /resync said: {reason}), and {TIME_SERVER} did not answer afterwards, so the clock could not be checked. The time server has to be reachable over UDP port 123."
            )),
            (None, None) => Err(format!(
                "{TIME_SERVER} did not answer after the synchronisation, so the clock could not be checked. The time server has to be reachable over UDP port 123."
            )),
        }
    }

    async fn fix_restart(&self) -> Result<String, String> {
        let state = self.fast_startup().await?;
        // Turned off since the scan: the restart is what is left.
        if !state.active() {
            return Ok("Fast Startup is already off: \"Shut down\" ends Windows completely. Restart once now to start fresh.".to_string());
        }
        if state.policy == Some(1) {
            return Err("A group policy (\"Require use of fast startup\") keeps Fast Startup on. Nothing was changed; restart Windows with Start -> Power -> Restart instead.".to_string());
        }

        self.safe_registry()
            .set_value_verified(
                SESSION_POWER_KEY,
                "HiberbootEnabled",
                &RegData::Dword(0),
                RegView::Default,
                Some(BackupSpec::key(
                    SESSION_POWER_KEY,
                    RegView::Default,
                    "Before turning Fast Startup off",
                )),
            )
            .await
            .map_err(|e| e.to_string())?;
        if self.fast_startup().await?.active() {
            return Err(
                "HiberbootEnabled was set to 0 but Fast Startup still reads as on.".to_string(),
            );
        }
        Ok("Fast Startup is off: \"Shut down\" now ends Windows completely. Restart once now to start fresh. To turn it back on: Control Panel -> Power Options -> Choose what the power buttons do.".to_string())
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for ClockRestartModule {
    fn id(&self) -> &'static str {
        "clock_restart"
    }

    fn name(&self) -> &'static str {
        "Clock & Restart"
    }

    fn description(&self) -> &'static str {
        "Compares the clock with an internet time server and checks whether Windows has really been restarted in the last two weeks"
    }

    fn icon(&self) -> &'static str {
        "[CLK]"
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

        send_progress(
            &progress_tx,
            self.id(),
            10,
            "Comparing the clock with time.windows.com...",
            Some("w32tm /stripchart"),
        )
        .await;
        match self.clock_offset().await {
            Ok(Some(offset)) if offset.abs() >= CLOCK_WARNING_SECS => {
                let off = describe_duration(offset);
                let direction = if offset > 0.0 { "behind" } else { "ahead" };
                let severity = if offset.abs() >= CLOCK_CRITICAL_SECS {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                let mut steps = Vec::new();
                if self.config.auto_restart_services {
                    steps.push("Start the Windows Time service".to_string());
                }
                steps.push("Run w32tm /resync /force".to_string());
                steps.push("Measure the offset again".to_string());
                issues.push(
                    Issue::new(
                        "clock_offset",
                        self.id(),
                        format!("The clock is {off} {direction}"),
                        "Clock & Restart",
                        severity,
                        RiskScore::Low,
                        format!(
                            "Windows' clock is {off} {direction} of the internet time. Beyond a minute, codes from authenticator apps are rejected; beyond an hour, websites and sign-ins fail with certificate errors. Windows corrects its clock by itself - when it has not, the Windows Time service is stopped or cannot reach its server."
                        ),
                        format!(
                            "w32tm /stripchart /computer:{TIME_SERVER}: offset {offset:+.3} s (positive: this clock is behind)"
                        ),
                        "Synchronise the clock now and measure again",
                        steps,
                    )
                    .with_benefit(RepairBenefit::Clock),
                );
            }
            Ok(Some(offset)) => {
                send_progress(
                    &progress_tx,
                    self.id(),
                    40,
                    "The clock is right",
                    Some(&format!("Off by {}.", describe_duration(offset))),
                )
                .await;
            }
            Ok(None) | Err(_) => {
                self.not_checked.push(CLOCK_NOT_CHECKED);
                send_progress(
                    &progress_tx,
                    self.id(),
                    40,
                    "The time server did not answer - the clock was not judged",
                    None,
                )
                .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            60,
            "Checking when Windows last really started...",
            None,
        )
        .await;
        let uptime = (self.uptime)();
        if uptime.is_none() {
            // Not checked is not "restarted lately": say so, raise nothing.
            self.not_checked.push(RESTART_NOT_CHECKED);
            send_progress(
                &progress_tx,
                self.id(),
                80,
                "The uptime could not be read - the last restart was not judged",
                None,
            )
            .await;
        }
        let uptime = uptime.unwrap_or_default();
        let days = uptime.as_secs() / 86_400;
        if days >= RESTART_OVERDUE_DAYS {
            let state = self.fast_startup().await;
            let fast = state.as_ref().is_ok_and(FastStartup::active);
            let policy_forced = state.as_ref().is_ok_and(|s| s.policy == Some(1));
            let details = format!(
                "Running since the last start: {}\n{}",
                describe_duration(uptime.as_secs_f64()),
                match &state {
                    Ok(state) => state.describe(),
                    Err(err) => format!("Fast Startup state unknown: {err}"),
                }
            );
            let issue = if fast && !policy_forced {
                let mut steps = Vec::new();
                if self.config.auto_backup_registry {
                    steps.push(format!("Back up registry key {SESSION_POWER_KEY}"));
                }
                steps.push(
                    "Set HiberbootEnabled to 0 (Control Panel -> Power Options -> Choose what the power buttons do)"
                        .to_string(),
                );
                steps.push("Restart Windows".to_string());
                Issue::new(
                    RESTART_OVERDUE,
                    self.id(),
                    format!("Windows has not restarted in {days} days"),
                    "Clock & Restart",
                    Severity::Warning,
                    RiskScore::High,
                    format!(
                        "Windows has been running for {days} days. Fast Startup is on, so \"Shut down\" does not end Windows: it hibernates the running system and resumes it at the next power-on - and sleep does not end it either. Stuck drivers, leaked memory and half-installed updates are carried along until a real restart. Only \"Restart\" starts Windows fresh, or \"Shut down\" once Fast Startup is off."
                    ),
                    details,
                    "Turn Fast Startup off so that \"Shut down\" starts Windows fresh, then restart once",
                    steps,
                )
                .with_requires_reboot(true)
                .with_benefit(RepairBenefit::FreshStart)
            } else if fast && policy_forced {
                // Policy forces Fast Startup on, so a repair would always refuse
                // to fight it: offer honest advice instead.
                Issue::new(
                    RESTART_OVERDUE,
                    self.id(),
                    format!("Windows has not restarted in {days} days"),
                    "Clock & Restart",
                    Severity::Info,
                    RiskScore::Low,
                    format!(
                        "Windows has been running for {days} days. A group policy (\"Require use of fast startup\") keeps Fast Startup on, so \"Shut down\" hibernates instead of restarting and WinMedic will not override the policy. Use \"Restart\" to start Windows fresh."
                    ),
                    details,
                    "Restart Windows (Start -> Power -> Restart)",
                    Vec::new(),
                )
                .with_advice_only()
            } else {
                // Advice: as a repair it changed nothing, and then waited for
                // the restart as if it had.
                Issue::new(
                    RESTART_OVERDUE,
                    self.id(),
                    format!("Windows has not restarted in {days} days"),
                    "Clock & Restart",
                    Severity::Info,
                    RiskScore::Low,
                    format!(
                        "Windows has been running for {days} days; sleep does not end it. Stuck drivers, leaked memory and half-installed updates are carried along until a restart, which is the first thing to try when the PC has become slow or unreliable."
                    ),
                    details,
                    "Restart Windows (Start -> Power -> Restart)",
                    Vec::new(),
                )
                .with_advice_only()
            };
            issues.push(issue);
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Clock and restart check complete",
            None,
        )
        .await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            "clock_offset" => self.fix_clock().await,
            RESTART_OVERDUE => self.fix_restart().await,
            _ => Err(format!("Unknown clock & restart issue id: {issue_id}")),
        }
    }
}

#[cfg(test)]
#[path = "clock_restart_tests.rs"]
mod tests;
