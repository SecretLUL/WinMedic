//! Windows service inspection, scoped stop/work/restart, verified re-enable,
//! and ensure-running lifecycle management.
//!
//! `sc query` reports whether a service is running, never how it starts, so a
//! check that looked for "disabled" in its output could not fire: a disabled
//! Windows Update or VSS service went unreported on every machine. `sc qc`
//! does report the start type, and as a number — its field names are the same
//! in every display language and the number is the value Windows stores, so
//! nothing here depends on the language.
//!
//! All service mutations go through three cohesive entry points so every module
//! shares the same `auto_restart_services` policy enforcement, command
//! timeouts, dependent handling, and read-back verification:
//! - [`with_stopped_services`]: scoped stop-work-restart with synchronous
//!   restart on both `Ok` and `Err` (and a drop safety net only for async
//!   cancellation).
//! - [`enable_service`]: `sc config` -> `sc qc` start-type read-back ->
//!   conditional `net start` -> `sc query` state read-back.
//! - [`ensure_running`]: `sc qc` check -> `sc query` check -> conditional
//!   `net start` -> `sc query` read-back (with optional `START_PENDING`
//!   polling).

use crate::utils::cmd::{CmdOutput, CommandRunner};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// `START_TYPE` 2: Windows starts the service at boot.
pub const SERVICE_AUTO_START: u32 = 2;
/// `START_TYPE` 3: Manual / on-demand start (`SERVICE_DEMAND_START`).
pub const SERVICE_DEMAND_START: u32 = 3;
/// `START_TYPE` 4: the service cannot be started, not even on demand.
pub const SERVICE_DISABLED: u32 = 4;

/// Start type configured via `sc.exe config <service> start= ...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    Auto,
    DelayedAuto,
    Demand,
}

impl StartMode {
    pub fn sc_arg(self) -> &'static str {
        match self {
            StartMode::Auto => "auto",
            StartMode::DelayedAuto => "delayed-auto",
            StartMode::Demand => "demand",
        }
    }

    /// The `Start` value Windows stores in the registry; a delayed start is 2
    /// as well, with `DelayedAutostart` 1 beside it.
    pub fn start_value(self) -> u64 {
        match self {
            StartMode::Auto | StartMode::DelayedAuto => u64::from(SERVICE_AUTO_START),
            StartMode::Demand => u64::from(SERVICE_DEMAND_START),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            StartMode::Auto => "Automatic",
            StartMode::DelayedAuto => "Automatic (Delayed Start)",
            StartMode::Demand => "Manual",
        }
    }
}

/// Timeout for fast `sc.exe` read-only queries (`query`, `qc`, `enumdepend`).
const SC_QUERY_TIMEOUT: Duration = Duration::from_secs(8);
/// Timeout for `sc.exe config`.
const SC_CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for `net.exe stop` and `net.exe start`.
const NET_SERVICE_TIMEOUT: Duration = Duration::from_secs(60);

/// The `START_TYPE` number in `sc qc` output.
pub fn parse_start_type(sc_qc_output: &str) -> Option<u32> {
    sc_qc_output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() != "START_TYPE" {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

/// `STATE` numbers `sc query` prints, the same in every language.
pub const SERVICE_STOPPED: u32 = 1;
pub const SERVICE_START_PENDING: u32 = 2;
pub const SERVICE_RUNNING: u32 = 4;

/// Whether a numeric `sc query` `STATE` represents a running or starting
/// service.
pub fn is_running_state(state: u32) -> bool {
    matches!(state, SERVICE_RUNNING | SERVICE_START_PENDING)
}

/// The `STATE` number in `sc query` output.
pub fn parse_state(sc_query_output: &str) -> Option<u32> {
    sc_query_output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() != "STATE" {
            return None;
        }
        value.split_whitespace().next()?.parse().ok()
    })
}

/// `TYPE` numbers `sc qc` prints, in hex: a kernel driver and a file system
/// driver. Win32 services have 0x10 and up.
pub const SERVICE_KERNEL_DRIVER: u32 = 0x1;
pub const SERVICE_FILE_SYSTEM_DRIVER: u32 = 0x2;

/// `WIN32_EXIT_CODE` 1077: not started since Windows started.
pub const ERROR_SERVICE_NEVER_STARTED: u32 = 1077;
/// `WIN32_EXIT_CODE` 1068: a service it depends on did not start. Windows
/// sets it whether it started the service at boot or someone did by hand
/// (seen in Windows Sandbox).
pub const ERROR_SERVICE_DEPENDENCY_FAIL: u32 = 1068;

/// What `sc qc` says about a service, its display name in the display
/// language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub service_type: u32,
    /// `START_TYPE`, a number in every display language; `None` when `sc`
    /// printed none.
    pub start_type: Option<u32>,
    pub display_name: String,
    /// The services it depends on (`DependOnService`); groups, which `sc`
    /// prints with a `+`, are left out.
    pub dependencies: Vec<String>,
}

impl ServiceConfig {
    pub fn is_driver(&self) -> bool {
        matches!(
            self.service_type,
            SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER
        )
    }
}

/// The fields of `sc` output: `KEY : value`, and the lines that continue a
/// list as ` : value` under it, with an empty key.
fn fields(output: &str) -> impl Iterator<Item = (&str, &str)> {
    output.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        Some((key.trim(), value.trim()))
    })
}

/// The configuration in `sc qc` output, or `None` when it holds none (the
/// service is not installed, or `sc` was refused).
pub fn parse_config(sc_qc_output: &str) -> Option<ServiceConfig> {
    let mut service_type = None;
    let mut start_type = None;
    let mut display_name = String::new();
    let mut dependencies = Vec::new();
    let mut in_dependencies = false;
    for (key, value) in fields(sc_qc_output) {
        in_dependencies = match key {
            "DEPENDENCIES" => true,
            "" => in_dependencies,
            _ => false,
        };
        match key {
            "TYPE" => {
                service_type = value
                    .split_whitespace()
                    .next()
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok());
            }
            "START_TYPE" => {
                start_type = value
                    .split_whitespace()
                    .next()
                    .and_then(|number| number.parse().ok());
            }
            "DISPLAY_NAME" => display_name = value.to_string(),
            _ if in_dependencies && !value.is_empty() && !value.starts_with('+') => {
                dependencies.push(value.to_string());
            }
            _ => {}
        }
    }
    Some(ServiceConfig {
        service_type: service_type?,
        start_type,
        display_name,
        dependencies,
    })
}

/// A service as `sc query type= service state= all` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub display_name: String,
    pub state: u32,
    pub exit_code: u32,
}

/// Every service in `sc query` output, which lists one or many.
pub fn parse_status_list(sc_query_output: &str) -> Vec<ServiceStatus> {
    let number = |value: &str| value.split_whitespace().next()?.parse().ok();
    let mut services: Vec<ServiceStatus> = Vec::new();
    for (key, value) in fields(sc_query_output) {
        if key == "SERVICE_NAME" {
            services.push(ServiceStatus {
                name: value.to_string(),
                display_name: String::new(),
                state: 0,
                exit_code: 0,
            });
            continue;
        }
        let Some(service) = services.last_mut() else {
            continue;
        };
        match key {
            "DISPLAY_NAME" => service.display_name = value.to_string(),
            "STATE" => service.state = number(value).unwrap_or(0),
            "WIN32_EXIT_CODE" => service.exit_code = number(value).unwrap_or(0),
            _ => {}
        }
    }
    services
}

/// Whether the service runs, is stopped, ..., or `None` when `sc query` did
/// not say. `net start` and `net stop` report in the display language, and
/// `net stop` of a service that is not running fails with exit code 2.
pub async fn state(runner: &dyn CommandRunner, service: &str) -> Result<Option<u32>, String> {
    let out = runner
        .run("sc.exe", &["query", service], SC_QUERY_TIMEOUT)
        .await?;
    Ok(parse_state(&out.stdout))
}

/// Query a single service's numeric state and `WIN32_EXIT_CODE` via
/// `sc.exe query <service>`. Returns `Ok(None)` only when Windows reports that
/// the service does not exist (exit code 1060). Any other non-zero exit code
/// or a zero exit without a `STATE` field returns `Err`.
pub async fn status(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<Option<ServiceStatus>, String> {
    let out = runner
        .run("sc.exe", &["query", service], SC_QUERY_TIMEOUT)
        .await?;
    if !out.success {
        if out.exit_code == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
            return Ok(None);
        }
        let detail = [out.stdout.trim(), out.stderr.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if detail.is_empty() {
            format!(
                "sc query '{service}' failed (exit code {:?})",
                out.exit_code
            )
        } else {
            format!(
                "sc query '{service}' failed (exit code {:?}): {detail}",
                out.exit_code
            )
        });
    }
    if let Some(svc_status) = parse_status_list(&out.stdout)
        .into_iter()
        .find(|s| s.state != 0)
    {
        return Ok(Some(svc_status));
    }
    if let Some(st) = parse_state(&out.stdout) {
        return Ok(Some(ServiceStatus {
            name: service.to_string(),
            display_name: String::new(),
            state: st,
            exit_code: 0,
        }));
    }
    Err(format!(
        "sc query '{service}' succeeded but reported no STATE"
    ))
}

/// `ERROR_SERVICE_DOES_NOT_EXIST` (1060): `sc qc` exit code when a service is
/// not installed on this Windows edition.
pub const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

/// The service's start type, or `Ok(None)` when Windows reports that the
/// service does not exist (`sc qc` exit code 1060). Any other non-zero exit
/// code (such as 5 Access Denied or 1722 RPC server unavailable) or a zero
/// exit without a `START_TYPE` field returns `Err`.
pub async fn start_type(runner: &dyn CommandRunner, service: &str) -> Result<Option<u32>, String> {
    let out = runner
        .run("sc.exe", &["qc", service], SC_QUERY_TIMEOUT)
        .await?;
    if !out.success {
        if out.exit_code == Some(ERROR_SERVICE_DOES_NOT_EXIST) {
            return Ok(None);
        }
        let detail = [out.stdout.trim(), out.stderr.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if detail.is_empty() {
            format!("sc qc '{service}' failed (exit code {:?})", out.exit_code)
        } else {
            format!(
                "sc qc '{service}' failed (exit code {:?}): {detail}",
                out.exit_code
            )
        });
    }
    parse_start_type(&out.stdout)
        .map(Some)
        .ok_or_else(|| format!("sc qc '{service}' succeeded but reported no START_TYPE"))
}

/// `sc enumdepend`'s buffer in bytes, room for any number of services: one
/// too small fails with exit code 234 instead of listing them.
const ENUMDEPEND_BUFFER: &str = "65536";

/// The services that depend on `service`, directly or not, and are not
/// stopped, in the order they have to be stopped: `sc enumdepend` lists the
/// one that starts last first.
pub async fn running_dependents(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<Vec<ServiceStatus>, String> {
    let out = runner
        .run(
            "sc.exe",
            &["enumdepend", service, ENUMDEPEND_BUFFER],
            SC_QUERY_TIMEOUT,
        )
        .await?;
    if !out.success {
        return Err(format!(
            "The services that depend on '{service}' could not be listed (sc enumdepend, exit code {:?})",
            out.exit_code
        ));
    }
    Ok(parse_status_list(&out.stdout)
        .into_iter()
        .filter(|s| s.state != SERVICE_STOPPED)
        .collect())
}

// ---------------------------------------------------------------------------
// Scoped Stop -> Work -> Synchronous Restart
// ---------------------------------------------------------------------------

/// Policy options for [`with_stopped_services`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedStopPolicy {
    /// Setting "Restart services automatically". When `false`,
    /// [`with_stopped_services`] refuses immediately without executing any
    /// commands.
    pub auto_restart_services: bool,
    /// When `true`, check `sc qc` before stopping and abort if any target
    /// service is missing or disabled (`START_TYPE 4`).
    pub require_enabled: bool,
}

/// Outcome of synchronously restarting all services stopped during a scoped
/// operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartOutcome {
    /// Every stopped service returned to `SERVICE_RUNNING` or
    /// `SERVICE_START_PENDING` (or no services had been stopped).
    AllRunning,
    /// Restart ran, but these services were not running on `sc query`
    /// read-back: `(service_name, state)`.
    NotRunning(Vec<(String, Option<u32>)>),
    /// Restart ran for all stopped services, but state read-back failed.
    VerifyFailed(String),
}

impl RestartOutcome {
    /// Format a list of `(service, state)` entries for user-facing messages.
    pub fn format_not_running(not_running: &[(String, Option<u32>)]) -> String {
        not_running
            .iter()
            .map(|(svc, st)| format!("{svc} (state {st:?})"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Format a truthful restart summary to append to an error returned after
    /// stopping services.
    pub fn error_note(&self, restarted_ok: &str, restart_hint: &str, verify_hint: &str) -> String {
        match self {
            Self::AllRunning => restarted_ok.to_string(),
            Self::NotRunning(list) => format!(
                "These services could not be started again: {}. {restart_hint}",
                Self::format_not_running(list)
            ),
            Self::VerifyFailed(err) => format!(
                "Could not confirm that the stopped services started again ({err}). {verify_hint}"
            ),
        }
    }
}

/// Output of [`with_stopped_services`] when the work closure succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedStopOutput<T> {
    pub value: T,
    pub restart: RestartOutcome,
}

/// Structured failure from [`with_stopped_services`].
///
/// Whenever at least one service was stopped before failure, `restart` has
/// already been awaited synchronously inline (never detached on drop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedStopError<E> {
    /// `auto_restart_services` was `false`; zero commands were executed.
    RestartDisallowed,
    /// Pre-check (`require_enabled`) found that `service` is not installed.
    NotInstalled(String),
    /// Pre-check (`require_enabled`) found that `service` is disabled.
    Disabled(String),
    /// Pre-check (`sc qc`) failed before any service was stopped.
    ConfigQueryFailed { service: String, error: String },
    /// Stopping a service (or a running dependent) failed; all services
    /// already stopped were synchronously restarted inline.
    StopFailed {
        error: String,
        restart: RestartOutcome,
    },
    /// The caller's work closure returned `Err(error)`; all stopped services
    /// were synchronously restarted inline.
    WorkFailed { error: E, restart: RestartOutcome },
}

/// Internal cancellation safety net held on the stack of
/// [`with_stopped_services`]. Normal `Ok` and `Err` paths ALWAYS call
/// [`Self::restart_sync`] inline and disarm the guard before returning; `Drop`
/// only fires if the caller's future is cancelled mid-flight.
struct StartAgain {
    runner: Arc<dyn CommandRunner>,
    /// In the order they were stopped.
    stopped: Vec<String>,
    armed: bool,
}

impl StartAgain {
    fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            stopped: Vec::new(),
            armed: true,
        }
    }

    /// `net stop` for `service` and a check that it stopped, after the same
    /// for each service that depends on it and runs. Left to `net stop`,
    /// those are asked about first (J/N), and with its input on NUL it reads
    /// no answer and stops nothing.
    async fn stop(&mut self, service: &str) -> Result<(), String> {
        for dependent in running_dependents(&*self.runner, service).await? {
            let st = self.stop_one(&dependent.name).await?;
            if st != Some(SERVICE_STOPPED) {
                return Err(format!(
                    "'{}', which depends on '{service}', did not stop (state {st:?})",
                    dependent.name
                ));
            }
        }
        let st = self.stop_one(service).await?;
        if st != Some(SERVICE_STOPPED) {
            return Err(format!("'{service}' did not stop (state {st:?})"));
        }
        Ok(())
    }

    /// `net stop`, then the state. Recorded first, so that a service that
    /// stops only halfway is started again too.
    async fn stop_one(&mut self, service: &str) -> Result<Option<u32>, String> {
        self.stopped.push(service.to_string());
        let _ = self
            .runner
            .run("net.exe", &["stop", service], NET_SERVICE_TIMEOUT)
            .await;
        state(&*self.runner, service).await
    }

    /// Synchronously `net start` every stopped service in reverse stop order
    /// (last stopped first) and verify each state via `sc query`. A service
    /// leaves the list only once both are through, so that a cancellation in
    /// the middle of its `net start` still has `Drop` start it again. Disarms
    /// `Drop` unconditionally on completion.
    async fn restart_sync(mut self) -> RestartOutcome {
        let mut not_running = Vec::new();
        let mut verify_error: Option<String> = None;
        while let Some(service) = self.stopped.last().cloned() {
            let _ = self
                .runner
                .run("net.exe", &["start", &service], NET_SERVICE_TIMEOUT)
                .await;
            let read_back = state(&*self.runner, &service).await;
            self.stopped.pop();
            match read_back {
                Ok(st) => {
                    if !st.is_some_and(is_running_state) {
                        not_running.push((service, st));
                    }
                }
                Err(err) => {
                    if verify_error.is_none() {
                        verify_error = Some(err);
                    }
                }
            }
        }
        self.armed = false;
        if let Some(err) = verify_error {
            RestartOutcome::VerifyFailed(err)
        } else if not_running.is_empty() {
            RestartOutcome::AllRunning
        } else {
            RestartOutcome::NotRunning(not_running)
        }
    }
}

impl Drop for StartAgain {
    fn drop(&mut self) {
        if !self.armed || self.stopped.is_empty() {
            return;
        }
        let runner = self.runner.clone();
        let stopped = std::mem::take(&mut self.stopped);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let starting = runtime.spawn(async move {
                for svc in stopped.iter().rev() {
                    let _ = runner
                        .run("net.exe", &["start", svc], Duration::from_secs(30))
                        .await;
                }
            });
            if let Ok(mut pending) = STARTING_AGAIN.lock() {
                pending.retain(|task| !task.is_finished());
                pending.push(starting);
            }
        }
    }
}

/// Run `work` while `services` (and their running dependents) are stopped,
/// then synchronously await restarting all stopped services on BOTH `Ok` and
/// `Err` paths.
///
/// 1. Enforces `policy.auto_restart_services` before executing any command.
/// 2. Optionally checks `sc qc` (`policy.require_enabled`) to reject missing
///    or disabled services up front.
/// 3. Stops each service in `services` (stopping its running dependents first
///    in `sc enumdepend` order) and verifies `SERVICE_STOPPED` via `sc query`.
///    On any stop failure, already-stopped services are synchronously restarted
///    before returning [`ScopedStopError::StopFailed`].
/// 4. Executes `work()`.
/// 5. Synchronously restarts every stopped service in LIFO order and verifies
///    running state via `sc query`, whether `work()` returned `Ok` or `Err`.
///
/// If the returned future is cancelled (dropped while awaiting), the internal
/// guard hands recovery of any still-stopped services to the Tokio runtime so
/// [`started_again`] can wait for them on shutdown.
pub async fn with_stopped_services<T, E, F, Fut>(
    runner: Arc<dyn CommandRunner>,
    services: &[&str],
    policy: ScopedStopPolicy,
    work: F,
) -> Result<ScopedStopOutput<T>, ScopedStopError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    if !policy.auto_restart_services {
        return Err(ScopedStopError::RestartDisallowed);
    }

    if policy.require_enabled {
        for &svc in services {
            match start_type(&*runner, svc).await {
                Ok(None) => return Err(ScopedStopError::NotInstalled(svc.to_string())),
                Ok(Some(SERVICE_DISABLED)) => {
                    return Err(ScopedStopError::Disabled(svc.to_string()));
                }
                Ok(Some(_)) => {}
                Err(error) => {
                    return Err(ScopedStopError::ConfigQueryFailed {
                        service: svc.to_string(),
                        error,
                    });
                }
            }
        }
    }

    let mut guard = StartAgain::new(runner);
    for &svc in services {
        if let Err(error) = guard.stop(svc).await {
            let restart = guard.restart_sync().await;
            return Err(ScopedStopError::StopFailed { error, restart });
        }
    }

    match work().await {
        Ok(value) => {
            let restart = guard.restart_sync().await;
            Ok(ScopedStopOutput { value, restart })
        }
        Err(error) => {
            let restart = guard.restart_sync().await;
            Err(ScopedStopError::WorkFailed { error, restart })
        }
    }
}

/// The tasks in which a cancelled [`with_stopped_services`] starts its
/// services again.
static STARTING_AGAIN: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// How long [`started_again`] is given where WinMedic is about to end: each
/// `net start` gets 30 seconds, and the update repairs stop three services
/// and the ones that depend on them.
pub const START_AGAIN_LIMIT: Duration = Duration::from_secs(120);

/// Wait, at most `limit`, until the services a repair left stopped when it
/// was cancelled have been started again.
///
/// A cancelled repair can only hand that work to the runtime in `Drop`. When
/// the program ends right after — Ctrl+C in a headless run, the window closing
/// — the runtime is gone within milliseconds, the task is dropped with it and
/// its `net.exe` ended: the update services or the print queue stayed stopped
/// until Windows restarted. Whoever ends the program waits here first.
pub async fn started_again(limit: Duration) {
    let pending = STARTING_AGAIN
        .lock()
        .map(|mut pending| std::mem::take(&mut *pending))
        .unwrap_or_default();
    let all = async {
        for task in pending {
            let _ = task.await;
        }
    };
    let _ = tokio::time::timeout(limit, all).await;
}

// ---------------------------------------------------------------------------
// Verified Re-enable (`sc config` -> `sc qc` -> conditional `net start` -> `sc query`)
// ---------------------------------------------------------------------------

/// Whether [`enable_service`] should start the service after verifying its new
/// start type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartAfterEnable {
    /// Only re-enable the start type; do not start the service.
    Skip,
    /// Start the service if `auto_restart_services` is `true`, otherwise skip
    /// starting due to user policy.
    IfAllowed(bool),
}

/// Outcome of the conditional start step in [`enable_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableStartOutcome {
    /// Caller passed [`StartAfterEnable::Skip`].
    NotRequested,
    /// Starting was skipped because `auto_restart_services` was `false`.
    SkippedByPolicy,
    /// `net start` ran and `sc query` confirmed `SERVICE_RUNNING` or
    /// `SERVICE_START_PENDING`.
    Running(u32),
    /// `net start` ran, but `sc query` reported the service is not running.
    NotRunning(Option<u32>),
    /// `net start` ran, but `sc query` failed.
    StateUnverified(String),
}

/// Verified outcome of [`enable_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableOutcome {
    /// Verified non-disabled `START_TYPE` read back via `sc qc`.
    pub start_type: u32,
    /// Outcome of the conditional start + state read-back.
    pub start: EnableStartOutcome,
}

/// Failure during [`enable_service`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableError {
    /// `sc config` failed to execute or returned non-zero.
    ConfigFailed(String),
    /// `sc qc` read-back failed (e.g. Access Denied, RPC error, or no
    /// `START_TYPE` field).
    ReadbackFailed(String),
    /// `sc qc` read-back reported exit 1060 (service not installed).
    ServiceMissing,
    /// `sc config` succeeded, but `sc qc` still reports `SERVICE_DISABLED`.
    StillDisabled,
}

/// Re-enable a service with verified read-back before any start attempt:
/// `sc config <service> start= <mode>` -> `sc qc <service>` start-type
/// read-back -> conditional `net start <service>` -> `sc query <service>`
/// state read-back.
pub async fn enable_service(
    runner: &dyn CommandRunner,
    service: &str,
    mode: StartMode,
    start_after: StartAfterEnable,
) -> Result<EnableOutcome, EnableError> {
    let config = runner
        .run(
            "sc.exe",
            &["config", service, "start=", mode.sc_arg()],
            SC_CONFIG_TIMEOUT,
        )
        .await
        .map_err(EnableError::ConfigFailed)?;
    if !config.success {
        let detail = [config.stdout.trim(), config.stderr.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("");
        return Err(EnableError::ConfigFailed(format!(
            "sc config {service} failed: {detail}"
        )));
    }

    let verified_start_type = match start_type(runner, service).await {
        Ok(Some(SERVICE_DISABLED)) => return Err(EnableError::StillDisabled),
        Ok(Some(st)) => st,
        Ok(None) => return Err(EnableError::ServiceMissing),
        Err(err) => return Err(EnableError::ReadbackFailed(err)),
    };

    let start = match start_after {
        StartAfterEnable::Skip => EnableStartOutcome::NotRequested,
        StartAfterEnable::IfAllowed(false) => EnableStartOutcome::SkippedByPolicy,
        StartAfterEnable::IfAllowed(true) => {
            let _ = runner
                .run("net.exe", &["start", service], NET_SERVICE_TIMEOUT)
                .await;
            match state(runner, service).await {
                Ok(Some(st)) if is_running_state(st) => EnableStartOutcome::Running(st),
                Ok(st) => EnableStartOutcome::NotRunning(st),
                Err(err) => EnableStartOutcome::StateUnverified(err),
            }
        }
    };

    Ok(EnableOutcome {
        start_type: verified_start_type,
        start,
    })
}

// ---------------------------------------------------------------------------
// Verified Ensure Running (`sc qc` -> `sc query` -> conditional `net start` -> `sc query`)
// ---------------------------------------------------------------------------

/// How [`ensure_running`] enforces `auto_restart_services`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    /// Starting a stopped service is permitted (`auto_restart_services == true`).
    AllowStart,
    /// Starting is disallowed (`auto_restart_services == false`); refuse
    /// immediately before querying Windows.
    DisallowImmediate,
    /// Starting is disallowed (`auto_restart_services == false`), but an
    /// already-running service succeeds without calling `net start`.
    AllowOnlyIfAlreadyRunning,
}

/// Polling configuration when waiting for `SERVICE_START_PENDING` to settle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartPoll {
    /// Maximum additional `sc query` polls while state is
    /// `SERVICE_START_PENDING`. `0` accepts `SERVICE_START_PENDING` without
    /// waiting.
    pub max_polls: usize,
    /// Delay between polls.
    pub interval: Duration,
}

impl StartPoll {
    /// Accept `SERVICE_RUNNING` or `SERVICE_START_PENDING` immediately.
    pub const IMMEDIATE: Self = Self {
        max_polls: 0,
        interval: Duration::ZERO,
    };

    /// Poll up to 20 times every 500 ms (10 seconds max) until the service
    /// leaves `SERVICE_START_PENDING`.
    pub const WAIT_RUNNING: Self = Self {
        max_polls: 20,
        interval: Duration::from_millis(500),
    };
}

/// Options for [`ensure_running`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnsureRunningOptions {
    pub policy: RestartPolicy,
    pub poll: StartPoll,
}

/// Successful outcome of [`ensure_running`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsureRunningOutcome {
    /// Service was already running (or settled to running from
    /// `SERVICE_START_PENDING`); `net start` was not called.
    AlreadyRunning(ServiceStatus),
    /// Service was started via `net start` and verified running via `sc query`.
    Started(ServiceStatus),
}

/// Failure during [`ensure_running`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsureRunningError {
    /// `auto_restart_services` is `false` and starting is required (or
    /// disallowed up front).
    RestartDisallowed,
    /// Service is not installed (`sc qc` / `sc query` exit 1060).
    NotInstalled,
    /// Service is disabled (`START_TYPE 4`).
    Disabled,
    /// Pre-start `sc qc` or `sc query` failed.
    QueryFailed(String),
    /// Invoking `net.exe start` failed at the runner layer.
    StartCommandError(String),
    /// Post-start `sc query` verification failed.
    VerifyFailed(String),
    /// Service disappeared (exit 1060) on post-start `sc query`.
    Disappeared,
    /// `net start` ran, but post-start `sc query` confirmed the service is not
    /// running.
    DidNotStart {
        status: ServiceStatus,
        start_output: CmdOutput,
    },
}

/// Format optional failure detail from a `net.exe start` [`CmdOutput`].
pub fn format_start_output_detail(start_output: &CmdOutput) -> String {
    if start_output.success {
        return String::new();
    }
    let msg = [start_output.stderr.trim(), start_output.stdout.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if msg.is_empty() {
        format!(" (net start exit code {:?})", start_output.exit_code)
    } else {
        format!(
            " (net start exit code {:?}: {})",
            start_output.exit_code,
            msg.lines().next().unwrap_or("")
        )
    }
}

async fn poll_while_starting(
    runner: &dyn CommandRunner,
    service: &str,
    mut current: ServiceStatus,
    poll: StartPoll,
) -> ServiceStatus {
    for _ in 0..poll.max_polls {
        if current.state != SERVICE_START_PENDING {
            break;
        }
        if !poll.interval.is_zero() {
            tokio::time::sleep(poll.interval).await;
        }
        match status(runner, service).await {
            Ok(Some(next)) => current = next,
            _ => break,
        }
    }
    current
}

/// Ensure a non-disabled Windows service is running:
/// 1. Enforces `options.policy` (`DisallowImmediate` returns before any command).
/// 2. Checks `sc qc` (`start_type`): rejects missing or `SERVICE_DISABLED`.
/// 3. Checks `sc query` (`status`): if already running (settling
///    `SERVICE_START_PENDING` when `options.poll.max_polls > 0`), returns
///    [`EnsureRunningOutcome::AlreadyRunning`] without calling `net start`.
/// 4. If stopped and `policy == AllowOnlyIfAlreadyRunning`, returns
///    [`EnsureRunningError::RestartDisallowed`].
/// 5. Starts via `net.exe start <service>`, reads back via `sc.exe query`, and
///    polls while `SERVICE_START_PENDING` per `options.poll`.
pub async fn ensure_running(
    runner: &dyn CommandRunner,
    service: &str,
    options: EnsureRunningOptions,
) -> Result<EnsureRunningOutcome, EnsureRunningError> {
    if options.policy == RestartPolicy::DisallowImmediate {
        return Err(EnsureRunningError::RestartDisallowed);
    }

    let st = start_type(runner, service)
        .await
        .map_err(EnsureRunningError::QueryFailed)?
        .ok_or(EnsureRunningError::NotInstalled)?;
    if st == SERVICE_DISABLED {
        return Err(EnsureRunningError::Disabled);
    }

    let before = status(runner, service)
        .await
        .map_err(EnsureRunningError::QueryFailed)?
        .ok_or(EnsureRunningError::NotInstalled)?;
    let before = if before.state == SERVICE_START_PENDING {
        poll_while_starting(runner, service, before, options.poll).await
    } else {
        before
    };
    if is_running_state(before.state) {
        return Ok(EnsureRunningOutcome::AlreadyRunning(before));
    }

    if options.policy == RestartPolicy::AllowOnlyIfAlreadyRunning {
        return Err(EnsureRunningError::RestartDisallowed);
    }

    let start_output = runner
        .run("net.exe", &["start", service], NET_SERVICE_TIMEOUT)
        .await
        .map_err(EnsureRunningError::StartCommandError)?;

    let after = status(runner, service)
        .await
        .map_err(EnsureRunningError::VerifyFailed)?
        .ok_or(EnsureRunningError::Disappeared)?;
    let after = poll_while_starting(runner, service, after, options.poll).await;

    if is_running_state(after.state) {
        Ok(EnsureRunningOutcome::Started(after))
    } else {
        Err(EnsureRunningError::DidNotStart {
            status: after,
            start_output,
        })
    }
}

/// Real `sc` output, and a service manager that answers with it, for other
/// modules' tests.
#[cfg(test)]
pub(crate) mod test_support {
    use crate::utils::cmd::{CmdOutput, CommandRunner};
    use crate::utils::decode::decode_output;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::sync::mpsc::Sender;

    /// What `net stop cryptsvc` printed in Windows Sandbox while three
    /// services that depend on it ran, its input on NUL: the question, then
    /// "no valid answer" on stderr. It stopped nothing.
    const NET_STOP_REFUSED: &[u8] =
        include_bytes!("../../tests/fixtures/console/net_stop_dependents_running_de.bin");
    const NET_STOP_REFUSED_STDERR: &[u8] =
        include_bytes!("../../tests/fixtures/console/net_stop_dependents_running_stderr_de.bin");

    /// The service manager as `net` and `sc` show it to repairs that inspect,
    /// configure, stop, or start services. `net stop` refuses while a service
    /// that depends on the one named runs, as captured in Windows Sandbox;
    /// `net start` starts only the one named (unless configured to refuse);
    /// `sc config` updates `start_type` (unless policy-locked or configured to
    /// fail); `sc qc` / `sc query` / `sc enumdepend` emit real Windows
    /// fixtures.
    pub struct ServiceManager {
        running: Mutex<Vec<String>>,
        /// `(service, start_type)` for `sc qc` / `sc config`.
        start_types: Mutex<Vec<(String, u32)>>,
        /// Services that `sc qc` and `sc query` report as exit 1060.
        missing: Mutex<Vec<String>>,
        /// Services where `sc config` succeeds but `start_type` remains unchanged.
        policy_locked: Vec<String>,
        /// Services where `sc config` returns a non-zero error.
        fail_config: Vec<(String, i32)>,
        /// Services where `sc qc` returns a non-zero error.
        fail_qc: Vec<(String, i32)>,
        /// Services where `sc query` returns a non-zero error.
        fail_query: Vec<(String, i32)>,
        /// Services where `net start` fails and state stays STOPPED with exit_code.
        refuse_start: Vec<(String, u32)>,
        /// `(service, remaining_pending_queries)` reported as `START_PENDING`
        /// after `net start` before transitioning to `RUNNING`.
        start_pending: Mutex<Vec<(String, usize)>>,
        /// `(service, the services that depend on it)`, for `net stop`.
        dependents: Vec<(String, Vec<String>)>,
        /// `(service, what sc enumdepend prints for it)`.
        enumdepend: Vec<(String, String)>,
        executed: Mutex<Vec<String>>,
    }

    impl ServiceManager {
        /// These services run, and none depends on another.
        pub fn running(services: &[&str]) -> Self {
            Self {
                running: Mutex::new(services.iter().map(|s| s.to_string()).collect()),
                start_types: Mutex::new(
                    services
                        .iter()
                        .map(|s| (s.to_string(), super::SERVICE_AUTO_START))
                        .collect(),
                ),
                missing: Mutex::new(Vec::new()),
                policy_locked: Vec::new(),
                fail_config: Vec::new(),
                fail_qc: Vec::new(),
                fail_query: Vec::new(),
                refuse_start: Vec::new(),
                start_pending: Mutex::new(Vec::new()),
                dependents: Vec::new(),
                enumdepend: Vec::new(),
                executed: Mutex::new(Vec::new()),
            }
        }

        /// Start with no running services (useful for `enable_service` / `ensure_running`).
        pub fn empty() -> Self {
            Self::running(&[])
        }

        /// Set a service's `sc qc` start type (default for running services is `2`).
        pub fn with_start_type(self, service: &str, start_type: u32) -> Self {
            let mut types = self.start_types.lock().unwrap();
            if let Some((_, existing)) = types
                .iter_mut()
                .find(|(s, _)| s.eq_ignore_ascii_case(service))
            {
                *existing = start_type;
            } else {
                types.push((service.to_string(), start_type));
            }
            drop(types);
            self
        }

        /// `sc qc` and `sc query` report exit 1060 (`ERROR_SERVICE_DOES_NOT_EXIST`).
        pub fn not_installed(self, service: &str) -> Self {
            self.missing.lock().unwrap().push(service.to_string());
            self
        }

        /// `sc config` returns exit 0, but `start_type` stays pinned (Group Policy).
        pub fn policy_locked(mut self, service: &str) -> Self {
            self.policy_locked.push(service.to_string());
            self
        }

        /// `sc config <service>` returns non-zero `exit_code`.
        pub fn fail_config(mut self, service: &str, exit_code: i32) -> Self {
            self.fail_config.push((service.to_string(), exit_code));
            self
        }

        /// `sc qc <service>` returns non-zero `exit_code`.
        pub fn fail_qc(mut self, service: &str, exit_code: i32) -> Self {
            self.fail_qc.push((service.to_string(), exit_code));
            self
        }

        /// `sc query <service>` returns non-zero `exit_code`.
        pub fn fail_query(mut self, service: &str, exit_code: i32) -> Self {
            self.fail_query.push((service.to_string(), exit_code));
            self
        }

        /// `net start <service>` fails with exit code 2 and `sc query` stays
        /// `STOPPED` with `win32_exit_code`.
        pub fn refuse_start(mut self, service: &str, win32_exit_code: u32) -> Self {
            self.refuse_start
                .push((service.to_string(), win32_exit_code));
            self
        }

        /// After `net start <service>`, report `START_PENDING` for `polls`
        /// consecutive `sc query` calls before reporting `RUNNING`.
        pub fn start_pending_polls(self, service: &str, polls: usize) -> Self {
            self.start_pending
                .lock()
                .unwrap()
                .push((service.to_string(), polls));
            self
        }

        /// `service` does not stop while one of `dependents` runs.
        pub fn depends(mut self, service: &str, dependents: &[&str]) -> Self {
            let dependents = dependents.iter().map(|s| s.to_string()).collect();
            self.dependents.push((service.to_string(), dependents));
            self
        }

        /// What `sc enumdepend <service>` prints.
        pub fn enumdepend(mut self, service: &str, output: String) -> Self {
            self.enumdepend.push((service.to_string(), output));
            self
        }

        pub fn executed(&self) -> Vec<String> {
            self.executed.lock().unwrap().clone()
        }

        /// The `net` commands run, in order.
        pub fn net_commands(&self) -> Vec<String> {
            let mut net = self.executed();
            net.retain(|c| c.starts_with("net.exe"));
            net
        }

        pub fn runs(&self, service: &str) -> bool {
            self.running
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.eq_ignore_ascii_case(service))
        }

        fn is_missing(&self, service: &str) -> bool {
            self.missing
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.eq_ignore_ascii_case(service))
        }

        fn current_start_type(&self, service: &str) -> u32 {
            self.start_types
                .lock()
                .unwrap()
                .iter()
                .find(|(s, _)| s.eq_ignore_ascii_case(service))
                .map_or(super::SERVICE_DEMAND_START, |(_, st)| *st)
        }
    }

    #[async_trait::async_trait]
    impl CommandRunner for ServiceManager {
        async fn run(
            &self,
            program: &str,
            args: &[&str],
            _timeout: Duration,
        ) -> Result<CmdOutput, String> {
            let command = format!("{program} {}", args.join(" "));
            self.executed.lock().unwrap().push(command.clone());
            match (program, args) {
                ("net.exe", ["stop", service]) => {
                    let blocked = self
                        .dependents
                        .iter()
                        .filter(|(s, _)| s.eq_ignore_ascii_case(service))
                        .flat_map(|(_, dependents)| dependents)
                        .any(|d| self.runs(d));
                    if blocked {
                        return Ok(CmdOutput {
                            success: false,
                            exit_code: Some(-1),
                            stdout: decode_output(NET_STOP_REFUSED),
                            stderr: decode_output(NET_STOP_REFUSED_STDERR),
                        });
                    }
                    let mut running = self.running.lock().unwrap();
                    running.retain(|s| !s.eq_ignore_ascii_case(service));
                    Ok(CmdOutput::ok(""))
                }
                ("net.exe", ["start", service]) => {
                    if self
                        .refuse_start
                        .iter()
                        .any(|(s, _)| s.eq_ignore_ascii_case(service))
                    {
                        return Ok(CmdOutput::failed(2, "The service could not be started."));
                    }
                    if !self.runs(service) {
                        self.running.lock().unwrap().push(service.to_string());
                    }
                    Ok(CmdOutput::ok(""))
                }
                ("sc.exe", ["config", service, "start=", mode]) => {
                    if let Some((_, code)) = self
                        .fail_config
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(service))
                    {
                        return Ok(CmdOutput::failed(*code, "ChangeServiceConfig FAILED"));
                    }
                    if !self
                        .policy_locked
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(service))
                    {
                        let new_type = match *mode {
                            "auto" | "delayed-auto" => super::SERVICE_AUTO_START,
                            "demand" => super::SERVICE_DEMAND_START,
                            "disabled" => super::SERVICE_DISABLED,
                            _ => super::SERVICE_DEMAND_START,
                        };
                        let mut types = self.start_types.lock().unwrap();
                        if let Some((_, existing)) = types
                            .iter_mut()
                            .find(|(s, _)| s.eq_ignore_ascii_case(service))
                        {
                            *existing = new_type;
                        } else {
                            types.push((service.to_string(), new_type));
                        }
                    }
                    Ok(CmdOutput::ok("[SC] ChangeServiceConfig SUCCESS"))
                }
                ("sc.exe", ["qc", service]) => {
                    if let Some((_, code)) = self
                        .fail_qc
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(service))
                    {
                        return Ok(CmdOutput::failed(*code, "OpenService FAILED"));
                    }
                    if self.is_missing(service) {
                        return Ok(CmdOutput::failed(
                            super::ERROR_SERVICE_DOES_NOT_EXIST,
                            "The specified service does not exist.",
                        ));
                    }
                    Ok(CmdOutput::ok(sc_qc_output(
                        service,
                        self.current_start_type(service),
                    )))
                }
                ("sc.exe", ["query", service]) => {
                    if let Some((_, code)) = self
                        .fail_query
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(service))
                    {
                        return Ok(CmdOutput::failed(*code, "OpenService FAILED"));
                    }
                    if self.is_missing(service) {
                        return Ok(CmdOutput::failed(
                            super::ERROR_SERVICE_DOES_NOT_EXIST,
                            "The specified service does not exist.",
                        ));
                    }
                    if self.runs(service) {
                        let mut pending = self.start_pending.lock().unwrap();
                        if let Some((_, left)) = pending
                            .iter_mut()
                            .find(|(s, _)| s.eq_ignore_ascii_case(service))
                            && *left > 0
                        {
                            *left -= 1;
                            return Ok(CmdOutput::ok(sc_query_output(
                                service,
                                super::SERVICE_START_PENDING,
                            )));
                        }
                        return Ok(CmdOutput::ok(sc_query_output(
                            service,
                            super::SERVICE_RUNNING,
                        )));
                    }
                    if let Some((_, exit_code)) = self
                        .refuse_start
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(service))
                    {
                        return Ok(CmdOutput::ok(sc_query_list(&[(
                            service,
                            service,
                            super::SERVICE_STOPPED,
                            *exit_code,
                        )])));
                    }
                    Ok(CmdOutput::ok(sc_query_output(
                        service,
                        super::SERVICE_STOPPED,
                    )))
                }
                ("sc.exe", ["enumdepend", service, _]) => self
                    .enumdepend
                    .iter()
                    .find(|(s, _)| s.eq_ignore_ascii_case(service))
                    .map(|(_, output)| CmdOutput::ok(output.clone()))
                    .ok_or_else(|| format!("no sc enumdepend output for {service}")),
                _ => Err(format!("ServiceManager does not know '{command}'")),
            }
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, String> {
            self.run(program, args, timeout).await
        }
    }

    /// What `sc enumdepend` printed for a service nothing depends on
    /// (wuauserv), for the spooler with Fax stopped, and for cryptsvc with
    /// the three services that depend on it stopped (the development PC) or
    /// running (Windows Sandbox).
    pub fn enumdepend_none() -> String {
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_enumdepend_none.bin"
        ))
    }

    pub fn enumdepend_spooler() -> String {
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_enumdepend_spooler.bin"
        ))
    }

    pub fn enumdepend_cryptsvc() -> String {
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_enumdepend_cryptsvc.bin"
        ))
    }

    pub fn enumdepend_cryptsvc_running() -> String {
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_enumdepend_cryptsvc_running.bin"
        ))
    }

    /// What `sc qc <service>` prints on a German Windows 11 for a service with
    /// this start type — the captured output of a disabled service, renamed and
    /// with its start type swapped.
    pub fn sc_qc_output(service: &str, start_type: u32) -> String {
        let name = match start_type {
            2 => "AUTO_START",
            3 => "DEMAND_START",
            4 => "DISABLED",
            _ => "BOOT_START",
        };
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_qc_disabled.bin"
        ))
        .replace("AppVClient", service)
        .replace("4   DISABLED", &format!("{start_type}   {name}"))
    }

    /// A list as `sc query type= service state= all` prints it, of
    /// `(name, display name, state, exit code)`: for each, the captured
    /// entry of a stopped service (WinMedicChainA, Windows Sandbox) or of a
    /// running one (RpcSs), renamed and with its exit code swapped.
    pub fn sc_query_list(services: &[(&str, &str, u32, u32)]) -> String {
        let list = decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_query_service_list.bin"
        ));
        let entry = |name: &str| {
            let start = list.find(&format!("SERVICE_NAME: {name}\r\n")).unwrap();
            let end = list[start..]
                .find("\r\n\r\n")
                .map_or(list.len(), |at| start + at + 4);
            list[start..end].to_string()
        };
        services
            .iter()
            .map(|&(name, display, state, exit_code)| {
                let (template, (old_name, old_display)) = if state == super::SERVICE_RUNNING {
                    (entry("RpcSs"), ("RpcSs", "Remoteprozeduraufruf (RPC)"))
                } else {
                    (
                        entry("WinMedicChainA"),
                        ("WinMedicChainA", "WinMedic Chain A"),
                    )
                };
                template
                    .replace(
                        &format!("SERVICE_NAME: {old_name}\r\n"),
                        &format!("SERVICE_NAME: {name}\r\n"),
                    )
                    .replace(
                        &format!("DISPLAY_NAME: {old_display}\r\n"),
                        &format!("DISPLAY_NAME: {display}\r\n"),
                    )
                    .replace("1068  (0x42c)", &format!("{exit_code}  ({exit_code:#x})"))
            })
            .collect()
    }

    /// What `sc query <service>` prints for a service in this state: the
    /// captured output of a stopped service, renamed and with its state
    /// swapped.
    pub fn sc_query_output(service: &str, state: u32) -> String {
        let name = match state {
            1 => "STOPPED",
            2 => "START_PENDING",
            _ => "RUNNING",
        };
        decode_output(include_bytes!(
            "../../tests/fixtures/console/sc_query_disabled_service.bin"
        ))
        .replace("AppVClient", service)
        .replace("1  STOPPED", &format!("{state}  {name}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::decode::decode_output;

    // Captured on a German Windows 11. `sc` keeps its field names in English
    // there, and the start type is a number either way.
    const QC_DISABLED: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_disabled.bin");
    const QC_DEMAND: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_demand.bin");
    const QUERY_OF_DISABLED: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_query_disabled_service.bin");

    #[test]
    fn reads_the_start_type_from_sc_qc() {
        assert_eq!(
            parse_start_type(&decode_output(QC_DISABLED)),
            Some(SERVICE_DISABLED)
        );
        assert_eq!(parse_start_type(&decode_output(QC_DEMAND)), Some(3));
    }

    #[test]
    fn sc_query_never_says_how_a_service_starts() {
        // The same disabled service, asked with `sc query`: only its state.
        // This is why the old checks never found a disabled service.
        let text = decode_output(QUERY_OF_DISABLED);
        assert!(text.contains("STOPPED"));
        assert!(!text.to_lowercase().contains("disabled"));
        assert_eq!(parse_start_type(&text), None);
    }

    #[test]
    fn reads_the_state_from_sc_query() {
        assert_eq!(
            parse_state(&decode_output(QUERY_OF_DISABLED)),
            Some(SERVICE_STOPPED)
        );
        assert_eq!(parse_state(&decode_output(QC_DEMAND)), None);
    }

    // `sc qc` on the development PC, 2026-10-09: CmService and HvHost as
    // Windows sets them up, the driver HvHost depends on, a file system
    // driver that depends on a group, and a service that does not exist.
    const QC_CMSERVICE: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_cmservice.bin");
    const QC_HVHOST: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_hvhost.bin");
    const QC_HVSERVICE: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_hvservice.bin");
    const QC_GROUP: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_qc_group_dependency.bin");
    const QC_MISSING: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_qc_not_installed_de.bin");

    #[test]
    fn reads_dependencies_over_several_lines() {
        let cm = parse_config(&decode_output(QC_CMSERVICE)).unwrap();
        assert_eq!(cm.dependencies, ["rpcss", "vmcompute", "hvhost"]);
        assert_eq!(cm.service_type, 0x20);
        assert_eq!(cm.display_name, "Container-Manager-Dienst");
        assert!(!cm.is_driver());

        let hv = parse_config(&decode_output(QC_HVHOST)).unwrap();
        assert_eq!(hv.dependencies, ["hvservice"]);
    }

    #[test]
    fn a_driver_has_type_1_or_2_and_groups_are_not_services() {
        let driver = parse_config(&decode_output(QC_HVSERVICE)).unwrap();
        assert!(driver.is_driver());
        assert!(driver.dependencies.is_empty());

        let file_system = parse_config(&decode_output(QC_GROUP)).unwrap();
        assert_eq!(file_system.service_type, SERVICE_FILE_SYSTEM_DRIVER);
        assert!(file_system.is_driver());
        assert!(file_system.dependencies.is_empty(), "+SCSI CDROM Class");
    }

    #[test]
    fn a_service_that_does_not_exist_has_no_configuration() {
        assert_eq!(parse_config(&decode_output(QC_MISSING)), None);
        assert_eq!(parse_config(""), None);
    }

    /// `sc query type= service state= all` in Windows Sandbox, with two test
    /// services: WinMedicChainA starts automatically and depends on
    /// WinMedicChainB, whose program does not exist.
    const SERVICE_LIST: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_query_service_list.bin");

    #[test]
    fn reads_every_service_in_a_list() {
        let services = parse_status_list(&decode_output(SERVICE_LIST));
        assert_eq!(services.len(), 268);
        let a = services
            .iter()
            .find(|s| s.name == "WinMedicChainA")
            .unwrap();
        assert_eq!(
            (a.state, a.exit_code),
            (SERVICE_STOPPED, ERROR_SERVICE_DEPENDENCY_FAIL)
        );
        assert_eq!(a.display_name, "WinMedic Chain A");
        // A service whose program is missing never ran: no exit code.
        let b = services
            .iter()
            .find(|s| s.name == "WinMedicChainB")
            .unwrap();
        assert_eq!((b.state, b.exit_code), (SERVICE_STOPPED, 0));
        let alg = services.iter().find(|s| s.name == "ALG").unwrap();
        assert_eq!(alg.exit_code, ERROR_SERVICE_NEVER_STARTED);
        assert!(services.iter().all(|s| s.state != 0), "every state read");
    }

    #[test]
    fn reads_one_service() {
        let one = parse_status_list(&decode_output(QUERY_OF_DISABLED));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].name, "AppVClient");
        assert_eq!(one[0].state, SERVICE_STOPPED);
    }

    /// #255: a repair dropped between stopping the print queue and starting
    /// it again only hands the start to the runtime. Whoever is about to end
    /// the program waits in `started_again`, and the service runs when that
    /// returns; without the wait the runtime, and `net start` with it, was
    /// gone first.
    #[tokio::test]
    async fn a_service_left_stopped_runs_once_started_again_returns() {
        let manager = Arc::new(
            test_support::ServiceManager::running(&["spooler"])
                .enumdepend("spooler", test_support::enumdepend_none()),
        );
        let mut services = StartAgain::new(manager.clone());
        services.stop("spooler").await.unwrap();
        assert!(!manager.runs("spooler"));

        drop(services);
        assert!(!manager.runs("spooler"), "the start is only a task so far");
        started_again(Duration::from_secs(30)).await;
        assert!(manager.runs("spooler"));
        assert_eq!(
            manager.net_commands(),
            ["net.exe stop spooler", "net.exe start spooler"]
        );
    }

    /// A repair cancelled in the middle of `net start` ends that `net.exe`
    /// with it; the service must still be started again.
    #[tokio::test]
    async fn a_restart_cancelled_during_net_start_is_tried_again() {
        use crate::utils::cmd::CmdOutput;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// Hangs in the first `net start`, as a slow service does.
        struct FirstStartHangs {
            manager: test_support::ServiceManager,
            hung: AtomicBool,
            hanging: tokio::sync::Notify,
        }

        #[async_trait::async_trait]
        impl CommandRunner for FirstStartHangs {
            async fn run(
                &self,
                program: &str,
                args: &[&str],
                timeout: Duration,
            ) -> Result<CmdOutput, String> {
                if args.first() == Some(&"start") && !self.hung.swap(true, Ordering::SeqCst) {
                    self.hanging.notify_one();
                    std::future::pending::<()>().await;
                }
                self.manager.run(program, args, timeout).await
            }

            async fn run_streaming(
                &self,
                program: &str,
                args: &[&str],
                _log_tx: Option<tokio::sync::mpsc::Sender<String>>,
                timeout: Duration,
            ) -> Result<CmdOutput, String> {
                self.run(program, args, timeout).await
            }
        }

        let runner = Arc::new(FirstStartHangs {
            manager: test_support::ServiceManager::running(&["spooler"])
                .enumdepend("spooler", test_support::enumdepend_none()),
            hung: AtomicBool::new(false),
            hanging: tokio::sync::Notify::new(),
        });
        let mut services = StartAgain::new(runner.clone());
        services.stop("spooler").await.unwrap();

        tokio::select! {
            _ = services.restart_sync() => panic!("the first start hangs"),
            () = runner.hanging.notified() => {}
        }
        assert!(!runner.manager.runs("spooler"));

        // Another test may have taken the task to wait for it, so its effect
        // is what counts.
        started_again(Duration::from_secs(30)).await;
        for _ in 0..500 {
            if runner.manager.runs("spooler") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the spooler was left stopped");
    }

    /// `sc enumdepend cryptsvc` in Windows Sandbox, the three services that
    /// depend on it running: the indirect ones too, the last to start first -
    /// the Smartlocker filter driver, which depends on AppIDSvc, before it.
    #[tokio::test]
    async fn running_dependents_come_in_the_order_to_stop_them() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};
        let mock = MockCommandRunner::new();
        mock.add_response(
            "enumdepend cryptsvc",
            CmdOutput::ok(test_support::enumdepend_cryptsvc_running()),
        );
        let names: Vec<String> = running_dependents(&mock, "cryptsvc")
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["IsolationSession", "applockerfltr", "AppIDSvc"]);
        assert_eq!(mock.executed(), ["sc.exe enumdepend cryptsvc 65536"]);
    }

    /// The development PC: the same three stopped, and Fax, which depends on
    /// the spooler, stopped. Nothing to stop first.
    #[tokio::test]
    async fn stopped_dependents_are_left_alone() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};
        let mock = MockCommandRunner::new();
        mock.add_response(
            "enumdepend cryptsvc",
            CmdOutput::ok(test_support::enumdepend_cryptsvc()),
        );
        mock.add_response(
            "enumdepend spooler",
            CmdOutput::ok(test_support::enumdepend_spooler()),
        );
        mock.add_response(
            "enumdepend wuauserv",
            CmdOutput::ok(test_support::enumdepend_none()),
        );
        for service in ["cryptsvc", "spooler", "wuauserv"] {
            assert!(running_dependents(&mock, service).await.unwrap().is_empty());
        }
    }

    /// A list that could not be read is not an empty one.
    #[tokio::test]
    async fn dependents_that_cannot_be_listed_are_an_error() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};
        let mock = MockCommandRunner::new();
        mock.add_response("enumdepend", CmdOutput::failed(234, ""));
        let err = running_dependents(&mock, "cryptsvc").await.unwrap_err();
        assert!(err.contains("exit code Some(234)"), "{err}");
    }

    #[test]
    fn output_without_a_start_type_yields_none() {
        assert_eq!(parse_start_type(""), None);
        assert_eq!(
            parse_start_type(
                "[SC] OpenService FEHLER 1060:\n\nDer angegebene Dienst ist nicht installiert."
            ),
            None
        );
    }

    #[tokio::test]
    async fn start_type_distinguishes_missing_service_from_errors_and_malformed_output() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};

        // Exit 1060 (ERROR_SERVICE_DOES_NOT_EXIST) -> Ok(None).
        let mock_1060 = MockCommandRunner::new();
        mock_1060.add_response(
            "qc NotInstalled",
            CmdOutput::with_output(ERROR_SERVICE_DOES_NOT_EXIST, decode_output(QC_MISSING), ""),
        );
        assert_eq!(start_type(&mock_1060, "NotInstalled").await, Ok(None));

        // Exit 5 (Access Denied) -> Err.
        let mock_5 = MockCommandRunner::new();
        mock_5.add_response(
            "qc ProtectedSvc",
            CmdOutput::with_output(5, "[SC] OpenService FAILED 5:\n\nAccess is denied.", ""),
        );
        let err = start_type(&mock_5, "ProtectedSvc").await.unwrap_err();
        assert!(err.contains("Some(5)"), "{err}");
        assert!(err.contains("Access is denied"), "{err}");

        // Exit 1722 (RPC server unavailable) -> Err.
        let mock_1722 = MockCommandRunner::new();
        mock_1722.add_response(
            "qc RpcDown",
            CmdOutput::failed(1722, "RPC server unavailable"),
        );
        let err = start_type(&mock_1722, "RpcDown").await.unwrap_err();
        assert!(err.contains("Some(1722)"), "{err}");

        // Exit 0 without START_TYPE -> Err (not Ok(None)).
        let mock_no_field = MockCommandRunner::new();
        mock_no_field.add_response("qc WeirdSvc", CmdOutput::ok("SERVICE_NAME: WeirdSvc\r\n"));
        let err = start_type(&mock_no_field, "WeirdSvc").await.unwrap_err();
        assert!(err.contains("no START_TYPE"), "{err}");

        // Exit 0 with valid START_TYPE -> Ok(Some(n)).
        let mock_ok = MockCommandRunner::new();
        mock_ok.add_response(
            "qc Dhcp",
            CmdOutput::ok(test_support::sc_qc_output("Dhcp", 2)),
        );
        assert_eq!(
            start_type(&mock_ok, "Dhcp").await,
            Ok(Some(SERVICE_AUTO_START))
        );
    }

    #[tokio::test]
    async fn status_distinguishes_missing_errors_malformed_and_valid_entries() {
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};

        let cases = [
            (
                "missing_1060",
                CmdOutput::failed(ERROR_SERVICE_DOES_NOT_EXIST, ""),
                Ok(None),
            ),
            (
                "stopped_with_exit_code",
                CmdOutput::ok(test_support::sc_query_list(&[(
                    "Audiosrv",
                    "Windows Audio",
                    SERVICE_STOPPED,
                    1068,
                )])),
                Ok(Some((SERVICE_STOPPED, 1068))),
            ),
            (
                "running",
                CmdOutput::ok(test_support::sc_query_output("Audiosrv", SERVICE_RUNNING)),
                Ok(Some((SERVICE_RUNNING, ERROR_SERVICE_NEVER_STARTED))),
            ),
        ];

        for (label, response, expected) in cases {
            let mock = MockCommandRunner::new();
            mock.add_response("query Audiosrv", response);
            let actual = status(&mock, "Audiosrv")
                .await
                .map(|opt| opt.map(|s| (s.state, s.exit_code)));
            assert_eq!(actual, expected, "{label}");
        }

        for (label, response) in [
            ("access_denied", CmdOutput::failed(5, "Access is denied.")),
            (
                "zero_exit_no_state",
                CmdOutput::ok("SERVICE_NAME: Audiosrv\r\n"),
            ),
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("query Audiosrv", response);
            assert!(status(&mock, "Audiosrv").await.is_err(), "{label}");
        }
    }

    #[tokio::test]
    async fn with_stopped_services_enforces_policy_and_require_enabled_prechecks() {
        // 1. Policy off -> immediate refusal, zero commands, work never runs.
        let manager = Arc::new(
            test_support::ServiceManager::running(&["wuauserv"])
                .enumdepend("wuauserv", test_support::enumdepend_none()),
        );
        let mut ran_work = false;
        let res = with_stopped_services(
            manager.clone(),
            &["wuauserv"],
            ScopedStopPolicy {
                auto_restart_services: false,
                require_enabled: true,
            },
            || {
                ran_work = true;
                async { Ok::<(), ()>(()) }
            },
        )
        .await;
        assert_eq!(res, Err(ScopedStopError::RestartDisallowed));
        assert!(!ran_work);
        assert!(manager.executed().is_empty());

        // 2. Table-driven pre-check rejections before stopping anything.
        type PrecheckCase = (
            &'static str,
            test_support::ServiceManager,
            fn(&ScopedStopError<()>) -> bool,
        );
        let precheck_cases: [PrecheckCase; 3] = [
            (
                "not_installed",
                test_support::ServiceManager::empty().not_installed("WSearch"),
                |e| matches!(e, ScopedStopError::NotInstalled(s) if s == "WSearch"),
            ),
            (
                "disabled",
                test_support::ServiceManager::empty().with_start_type("WSearch", SERVICE_DISABLED),
                |e| matches!(e, ScopedStopError::Disabled(s) if s == "WSearch"),
            ),
            (
                "qc_access_denied",
                test_support::ServiceManager::empty().fail_qc("WSearch", 5),
                |e| matches!(e, ScopedStopError::ConfigQueryFailed { service, .. } if service == "WSearch"),
            ),
        ];

        for (label, scm, check) in precheck_cases {
            let scm = Arc::new(scm);
            let mut work_called = false;
            let err = with_stopped_services(
                scm.clone(),
                &["WSearch"],
                ScopedStopPolicy {
                    auto_restart_services: true,
                    require_enabled: true,
                },
                || {
                    work_called = true;
                    async { Ok::<(), ()>(()) }
                },
            )
            .await
            .unwrap_err();
            assert!(check(&err), "{label}: unexpected {err:?}");
            assert!(!work_called, "{label}: work must not run");
            assert!(
                scm.net_commands().is_empty(),
                "{label}: must not stop/start any service: {:?}",
                scm.executed()
            );
        }
    }

    #[tokio::test]
    async fn with_stopped_services_stops_dependents_and_restarts_synchronously_on_ok_and_err() {
        let make_scm = || {
            Arc::new(
                test_support::ServiceManager::running(&[
                    "wuauserv",
                    "cryptsvc",
                    "IsolationSession",
                    "applockerfltr",
                    "AppIDSvc",
                ])
                .depends(
                    "cryptsvc",
                    &["IsolationSession", "applockerfltr", "AppIDSvc"],
                )
                .depends("AppIDSvc", &["applockerfltr"])
                .enumdepend("wuauserv", test_support::enumdepend_none())
                .enumdepend("cryptsvc", test_support::enumdepend_cryptsvc_running()),
            )
        };
        let policy = ScopedStopPolicy {
            auto_restart_services: true,
            require_enabled: true,
        };
        const EXPECTED_NET: &[&str] = &[
            "net.exe stop wuauserv",
            "net.exe stop IsolationSession",
            "net.exe stop applockerfltr",
            "net.exe stop AppIDSvc",
            "net.exe stop cryptsvc",
            "net.exe start cryptsvc",
            "net.exe start AppIDSvc",
            "net.exe start applockerfltr",
            "net.exe start IsolationSession",
            "net.exe start wuauserv",
        ];

        // Ok path: work runs while all stopped, restart completes inline.
        let scm_ok = make_scm();
        let scm_probe = scm_ok.clone();
        let out = with_stopped_services(
            scm_ok.clone(),
            &["wuauserv", "cryptsvc"],
            policy,
            || async move {
                assert!(!scm_probe.runs("wuauserv") && !scm_probe.runs("cryptsvc"));
                assert!(!scm_probe.runs("AppIDSvc") && !scm_probe.runs("IsolationSession"));
                Ok::<u32, &str>(42)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            ScopedStopOutput {
                value: 42,
                restart: RestartOutcome::AllRunning,
            }
        );
        assert_eq!(scm_ok.net_commands(), EXPECTED_NET);
        assert!(scm_ok.runs("wuauserv") && scm_ok.runs("cryptsvc") && scm_ok.runs("AppIDSvc"));

        // Err path: restart completes synchronously BEFORE returning Err (no settle/started_again).
        let scm_err = make_scm();
        let err = with_stopped_services(
            scm_err.clone(),
            &["wuauserv", "cryptsvc"],
            policy,
            || async { Err::<u32, &str>("work_failed") },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err,
            ScopedStopError::WorkFailed {
                error: "work_failed",
                restart: RestartOutcome::AllRunning,
            }
        );
        assert_eq!(scm_err.net_commands(), EXPECTED_NET);
        assert!(scm_err.runs("wuauserv") && scm_err.runs("cryptsvc") && scm_err.runs("AppIDSvc"));
    }

    #[tokio::test]
    async fn with_stopped_services_restarts_synchronously_on_stop_failure_and_reports_restart_failures()
     {
        // Case 1: dependent refuses to stop -> work never runs, already-stopped services restart inline.
        let scm = Arc::new(
            test_support::ServiceManager::running(&[
                "wuauserv",
                "cryptsvc",
                "IsolationSession",
                "applockerfltr",
                "AppIDSvc",
                "Unlisted",
            ])
            .depends("IsolationSession", &["Unlisted"])
            .enumdepend("wuauserv", test_support::enumdepend_none())
            .enumdepend("cryptsvc", test_support::enumdepend_cryptsvc_running()),
        );
        let mut work_ran = false;
        let err = with_stopped_services(
            scm.clone(),
            &["wuauserv", "cryptsvc"],
            ScopedStopPolicy {
                auto_restart_services: true,
                require_enabled: false,
            },
            || {
                work_ran = true;
                async { Ok::<(), ()>(()) }
            },
        )
        .await
        .unwrap_err();
        assert!(!work_ran);
        assert!(matches!(
            err,
            ScopedStopError::StopFailed {
                restart: RestartOutcome::AllRunning,
                ..
            }
        ));
        assert_eq!(
            scm.net_commands(),
            [
                "net.exe stop wuauserv",
                "net.exe stop IsolationSession",
                "net.exe start IsolationSession",
                "net.exe start wuauserv",
            ]
        );
        assert!(scm.runs("wuauserv") && scm.runs("IsolationSession"));

        // Case 2: work succeeds, one service refuses to restart -> NotRunning names it while siblings still restart.
        let scm_no_start = Arc::new(
            test_support::ServiceManager::running(&["wuauserv", "bits"])
                .refuse_start("bits", 1068)
                .enumdepend("wuauserv", test_support::enumdepend_none())
                .enumdepend("bits", test_support::enumdepend_none()),
        );
        let out = with_stopped_services(
            scm_no_start.clone(),
            &["wuauserv", "bits"],
            ScopedStopPolicy {
                auto_restart_services: true,
                require_enabled: false,
            },
            || async { Ok::<(), ()>(()) },
        )
        .await
        .unwrap();
        assert_eq!(
            out.restart,
            RestartOutcome::NotRunning(vec![("bits".to_string(), Some(SERVICE_STOPPED))])
        );
        assert!(
            scm_no_start.runs("wuauserv"),
            "sibling service must still be restarted when another fails"
        );

        // Case 3: state query fails on first restarted service -> sibling STILL gets net start, and returns VerifyFailed.
        use crate::utils::cmd::{CmdOutput, MockCommandRunner};
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response("enumdepend", CmdOutput::ok(test_support::enumdepend_none()));
        mock.add_response("net.exe", CmdOutput::ok(""));
        mock.add_response(
            "query wuauserv",
            CmdOutput::ok(test_support::sc_query_output("wuauserv", SERVICE_STOPPED)),
        );
        mock.add_response_after(
            "net.exe start wuauserv",
            "query wuauserv",
            CmdOutput::ok(test_support::sc_query_output("wuauserv", SERVICE_RUNNING)),
        );
        mock.add_sequence(
            "query bits",
            [
                Ok(CmdOutput::ok(test_support::sc_query_output(
                    "bits",
                    SERVICE_STOPPED,
                ))),
                Err("rpc failed".to_string()),
            ],
        );
        let out = with_stopped_services(
            mock.clone(),
            &["wuauserv", "bits"],
            ScopedStopPolicy {
                auto_restart_services: true,
                require_enabled: false,
            },
            || async { Ok::<(), ()>(()) },
        )
        .await
        .unwrap();
        assert!(matches!(out.restart, RestartOutcome::VerifyFailed(_)));
        let starts: Vec<String> = mock
            .executed()
            .into_iter()
            .filter(|c| c.starts_with("net.exe start "))
            .collect();
        assert_eq!(starts, ["net.exe start bits", "net.exe start wuauserv"]);
    }

    #[tokio::test]
    async fn enable_service_verifies_start_type_before_conditional_start_and_reads_state() {
        // Table-driven happy/partial-start paths.
        let ok_cases = [
            (
                "auto_start_running",
                StartMode::Auto,
                StartAfterEnable::IfAllowed(true),
                false,
                SERVICE_AUTO_START,
                EnableStartOutcome::Running(SERVICE_RUNNING),
                vec![
                    "sc.exe config Dhcp start= auto",
                    "sc.exe qc Dhcp",
                    "net.exe start Dhcp",
                    "sc.exe query Dhcp",
                ],
            ),
            (
                "auto_start_refused_reports_not_running",
                StartMode::Auto,
                StartAfterEnable::IfAllowed(true),
                true,
                SERVICE_AUTO_START,
                EnableStartOutcome::NotRunning(Some(SERVICE_STOPPED)),
                vec![
                    "sc.exe config Dhcp start= auto",
                    "sc.exe qc Dhcp",
                    "net.exe start Dhcp",
                    "sc.exe query Dhcp",
                ],
            ),
            (
                "auto_policy_off_skips_net_start",
                StartMode::Auto,
                StartAfterEnable::IfAllowed(false),
                false,
                SERVICE_AUTO_START,
                EnableStartOutcome::SkippedByPolicy,
                vec!["sc.exe config Dhcp start= auto", "sc.exe qc Dhcp"],
            ),
            (
                "delayed_auto_start_running",
                StartMode::DelayedAuto,
                StartAfterEnable::IfAllowed(true),
                false,
                SERVICE_AUTO_START,
                EnableStartOutcome::Running(SERVICE_RUNNING),
                vec![
                    "sc.exe config Dhcp start= delayed-auto",
                    "sc.exe qc Dhcp",
                    "net.exe start Dhcp",
                    "sc.exe query Dhcp",
                ],
            ),
            (
                "demand_skip_does_not_start",
                StartMode::Demand,
                StartAfterEnable::Skip,
                false,
                SERVICE_DEMAND_START,
                EnableStartOutcome::NotRequested,
                vec!["sc.exe config Dhcp start= demand", "sc.exe qc Dhcp"],
            ),
        ];

        for (label, mode, start_after, refuse_start, want_start_type, want_start, want_cmds) in
            ok_cases
        {
            let mut scm =
                test_support::ServiceManager::empty().with_start_type("Dhcp", SERVICE_DISABLED);
            if refuse_start {
                scm = scm.refuse_start("Dhcp", 1068);
            }
            let out = enable_service(&scm, "Dhcp", mode, start_after)
                .await
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_eq!(out.start_type, want_start_type, "{label}");
            assert_eq!(out.start, want_start, "{label}");
            assert_eq!(scm.executed(), want_cmds, "{label}");
        }

        // Post-start sc query failure -> EnableStartOutcome::NotRunning(None) (state() returns None on non-zero output without STATE).
        let scm_query_fail = test_support::ServiceManager::empty()
            .with_start_type("Dhcp", SERVICE_DISABLED)
            .fail_query("Dhcp", 5);
        let out = enable_service(
            &scm_query_fail,
            "Dhcp",
            StartMode::Auto,
            StartAfterEnable::IfAllowed(true),
        )
        .await
        .unwrap();
        assert_eq!(out.start_type, SERVICE_AUTO_START);
        assert_eq!(out.start, EnableStartOutcome::NotRunning(None));

        // Table-driven failure paths: net start MUST NEVER run.
        type EnableErrCase = (
            &'static str,
            test_support::ServiceManager,
            fn(&EnableError) -> bool,
        );
        let err_cases: [EnableErrCase; 4] = [
            (
                "config_failed",
                test_support::ServiceManager::empty().fail_config("vss", 5),
                |e| matches!(e, EnableError::ConfigFailed(_)),
            ),
            (
                "still_disabled_policy_locked",
                test_support::ServiceManager::empty()
                    .with_start_type("vss", SERVICE_DISABLED)
                    .policy_locked("vss"),
                |e| matches!(e, EnableError::StillDisabled),
            ),
            (
                "service_missing_1060",
                test_support::ServiceManager::empty().not_installed("vss"),
                |e| matches!(e, EnableError::ServiceMissing),
            ),
            (
                "qc_readback_access_denied",
                test_support::ServiceManager::empty().fail_qc("vss", 5),
                |e| matches!(e, EnableError::ReadbackFailed(_)),
            ),
        ];

        for (label, scm, check) in err_cases {
            let err = enable_service(
                &scm,
                "vss",
                StartMode::Demand,
                StartAfterEnable::IfAllowed(true),
            )
            .await
            .unwrap_err();
            assert!(check(&err), "{label}: unexpected {err:?}");
            assert!(
                scm.net_commands().is_empty(),
                "{label}: net start must never run when start_type read-back fails: {:?}",
                scm.executed()
            );
        }
    }

    #[tokio::test]
    async fn ensure_running_handles_policy_states_and_start_pending_polling() {
        let fast_poll = StartPoll {
            max_polls: 5,
            interval: Duration::ZERO,
        };

        // 1. DisallowImmediate refuses before running any command.
        let scm = test_support::ServiceManager::empty().with_start_type("Audiosrv", 2);
        assert_eq!(
            ensure_running(
                &scm,
                "Audiosrv",
                EnsureRunningOptions {
                    policy: RestartPolicy::DisallowImmediate,
                    poll: StartPoll::IMMEDIATE,
                },
            )
            .await,
            Err(EnsureRunningError::RestartDisallowed)
        );
        assert!(scm.executed().is_empty());

        // 2. AllowOnlyIfAlreadyRunning: running -> Ok(AlreadyRunning), stopped -> Err(RestartDisallowed).
        let scm_running = test_support::ServiceManager::running(&["W32Time"]);
        let res = ensure_running(
            &scm_running,
            "W32Time",
            EnsureRunningOptions {
                policy: RestartPolicy::AllowOnlyIfAlreadyRunning,
                poll: fast_poll,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(res, EnsureRunningOutcome::AlreadyRunning(s) if s.state == SERVICE_RUNNING)
        );
        assert!(scm_running.net_commands().is_empty());

        let scm_stopped = test_support::ServiceManager::empty().with_start_type("W32Time", 3);
        assert_eq!(
            ensure_running(
                &scm_stopped,
                "W32Time",
                EnsureRunningOptions {
                    policy: RestartPolicy::AllowOnlyIfAlreadyRunning,
                    poll: fast_poll,
                },
            )
            .await,
            Err(EnsureRunningError::RestartDisallowed)
        );
        assert!(scm_stopped.net_commands().is_empty());

        // 3. Disabled, NotInstalled, and sc query Access Denied fail without calling net start.
        for (label, scm, check) in [
            (
                "disabled",
                test_support::ServiceManager::empty().with_start_type("Audiosrv", SERVICE_DISABLED),
                (|e: &EnsureRunningError| matches!(e, EnsureRunningError::Disabled))
                    as fn(&EnsureRunningError) -> bool,
            ),
            (
                "not_installed",
                test_support::ServiceManager::empty().not_installed("Audiosrv"),
                |e| matches!(e, EnsureRunningError::NotInstalled),
            ),
            (
                "query_access_denied",
                test_support::ServiceManager::empty()
                    .with_start_type("Audiosrv", SERVICE_AUTO_START)
                    .fail_query("Audiosrv", 5),
                |e| matches!(e, EnsureRunningError::QueryFailed(_)),
            ),
        ] {
            let err = ensure_running(
                &scm,
                "Audiosrv",
                EnsureRunningOptions {
                    policy: RestartPolicy::AllowStart,
                    poll: StartPoll::IMMEDIATE,
                },
            )
            .await
            .unwrap_err();
            assert!(check(&err), "{label}: unexpected {err:?}");
            assert!(scm.net_commands().is_empty(), "{label}");
        }

        // 4. Stopped -> net start -> polls through START_PENDING twice -> RUNNING.
        let scm_pending = test_support::ServiceManager::empty()
            .with_start_type("W32Time", SERVICE_DEMAND_START)
            .start_pending_polls("W32Time", 2);
        let started = ensure_running(
            &scm_pending,
            "W32Time",
            EnsureRunningOptions {
                policy: RestartPolicy::AllowStart,
                poll: fast_poll,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(started, EnsureRunningOutcome::Started(ref s) if s.state == SERVICE_RUNNING),
            "{started:?}"
        );
        assert_eq!(
            scm_pending.executed(),
            [
                "sc.exe qc W32Time",
                "sc.exe query W32Time",
                "net.exe start W32Time",
                "sc.exe query W32Time",
                "sc.exe query W32Time",
                "sc.exe query W32Time",
            ]
        );

        // 5. Refuses to start -> DidNotStart carries WIN32_EXIT_CODE and net start output.
        let scm_refused = test_support::ServiceManager::empty()
            .with_start_type("Audiosrv", SERVICE_AUTO_START)
            .refuse_start("Audiosrv", 1068);
        let err = ensure_running(
            &scm_refused,
            "Audiosrv",
            EnsureRunningOptions {
                policy: RestartPolicy::AllowStart,
                poll: StartPoll::IMMEDIATE,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                EnsureRunningError::DidNotStart {
                    status: ServiceStatus {
                        state: SERVICE_STOPPED,
                        exit_code: 1068,
                        ..
                    },
                    start_output: CmdOutput {
                        success: false,
                        exit_code: Some(2),
                        ..
                    },
                }
            ),
            "{err:?}"
        );
    }
}
