//! Windows service inspection, scoped stop/work/restart, verified re-enable,
//! and ensure-running lifecycle management.
//! Uses numeric `sc qc` / `sc query` fields so checks are locale-independent.

use crate::utils::cmd::{CmdOutput, CommandRunner};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

pub const SERVICE_AUTO_START: u32 = 2;
pub const SERVICE_DEMAND_START: u32 = 3;
pub const SERVICE_DISABLED: u32 = 4;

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

const SC_QUERY_TIMEOUT: Duration = Duration::from_secs(8);
const SC_CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
const NET_SERVICE_TIMEOUT: Duration = Duration::from_secs(60);

pub fn parse_start_type(sc_qc_output: &str) -> Option<u32> {
    parse_numeric_field(sc_qc_output, "START_TYPE")
}

pub const SERVICE_STOPPED: u32 = 1;
pub const SERVICE_START_PENDING: u32 = 2;
pub const SERVICE_RUNNING: u32 = 4;

pub fn is_running_state(state: u32) -> bool {
    matches!(state, SERVICE_RUNNING | SERVICE_START_PENDING)
}

pub fn parse_state(sc_query_output: &str) -> Option<u32> {
    parse_numeric_field(sc_query_output, "STATE")
}

pub const SERVICE_KERNEL_DRIVER: u32 = 0x1;
pub const SERVICE_FILE_SYSTEM_DRIVER: u32 = 0x2;
pub const ERROR_SERVICE_NEVER_STARTED: u32 = 1077;
pub const ERROR_SERVICE_DEPENDENCY_FAIL: u32 = 1068;
pub const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub service_type: u32,
    pub start_type: Option<u32>,
    pub display_name: String,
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

fn fields(output: &str) -> impl Iterator<Item = (&str, &str)> {
    output
        .lines()
        .filter_map(|line| line.split_once(':').map(|(k, v)| (k.trim(), v.trim())))
}

fn parse_first_u32(value: &str) -> Option<u32> {
    value.split_whitespace().next()?.parse().ok()
}

fn parse_numeric_field(output: &str, field_name: &str) -> Option<u32> {
    fields(output).find_map(|(k, v)| (k == field_name).then_some(v).and_then(parse_first_u32))
}

pub fn parse_config(sc_qc_output: &str) -> Option<ServiceConfig> {
    let (mut service_type, mut start_type) = (None, None);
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
            "START_TYPE" => start_type = parse_first_u32(value),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub display_name: String,
    pub state: u32,
    pub exit_code: u32,
}

pub fn parse_status_list(sc_query_output: &str) -> Vec<ServiceStatus> {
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
            "STATE" => service.state = parse_first_u32(value).unwrap_or(0),
            "WIN32_EXIT_CODE" => service.exit_code = parse_first_u32(value).unwrap_or(0),
            _ => {}
        }
    }
    services
}

async fn run_sc_query(
    runner: &dyn CommandRunner,
    subcommand: &str,
    service: &str,
) -> Result<Option<String>, String> {
    let out = runner
        .run("sc.exe", &[subcommand, service], SC_QUERY_TIMEOUT)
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
                "sc {subcommand} '{service}' failed (exit code {:?})",
                out.exit_code
            )
        } else {
            format!(
                "sc {subcommand} '{service}' failed (exit code {:?}): {detail}",
                out.exit_code
            )
        });
    }
    Ok(Some(out.stdout))
}

pub async fn state(runner: &dyn CommandRunner, service: &str) -> Result<Option<u32>, String> {
    let out = runner
        .run("sc.exe", &["query", service], SC_QUERY_TIMEOUT)
        .await?;
    Ok(parse_state(&out.stdout))
}

pub async fn status(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<Option<ServiceStatus>, String> {
    let Some(stdout) = run_sc_query(runner, "query", service).await? else {
        return Ok(None);
    };
    if let Some(svc_status) = parse_status_list(&stdout)
        .into_iter()
        .find(|s| s.state != 0)
    {
        return Ok(Some(svc_status));
    }
    parse_state(&stdout)
        .map(|state| {
            Some(ServiceStatus {
                name: service.to_string(),
                display_name: String::new(),
                state,
                exit_code: 0,
            })
        })
        .ok_or_else(|| format!("sc query '{service}' succeeded but reported no STATE"))
}

pub async fn start_type(runner: &dyn CommandRunner, service: &str) -> Result<Option<u32>, String> {
    let Some(stdout) = run_sc_query(runner, "qc", service).await? else {
        return Ok(None);
    };
    parse_start_type(&stdout)
        .map(Some)
        .ok_or_else(|| format!("sc qc '{service}' succeeded but reported no START_TYPE"))
}

pub async fn config(
    runner: &dyn CommandRunner,
    service: &str,
) -> Result<Option<ServiceConfig>, String> {
    let Some(stdout) = run_sc_query(runner, "qc", service).await? else {
        return Ok(None);
    };
    parse_config(&stdout)
        .map(Some)
        .ok_or_else(|| format!("sc qc '{service}' succeeded but reported no TYPE"))
}

pub async fn all_statuses(runner: &dyn CommandRunner) -> Result<Vec<ServiceStatus>, String> {
    let out = runner
        .run(
            "sc.exe",
            &["query", "type=", "service", "state=", "all"],
            Duration::from_secs(30),
        )
        .await?;
    let statuses = parse_status_list(&out.stdout);
    if !out.success || statuses.is_empty() {
        return Err(format!(
            "sc query listed no services (exit code {:?})",
            out.exit_code
        ));
    }
    Ok(statuses)
}

// Large buffer prevents exit 234 (ERROR_MORE_DATA) on services with many dependents.
const ENUMDEPEND_BUFFER: &str = "65536";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedStopPolicy {
    pub auto_restart_services: bool,
    pub require_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartOutcome {
    AllRunning,
    NotRunning(Vec<(String, Option<u32>)>),
    VerifyFailed(String),
}

impl RestartOutcome {
    pub fn format_not_running(not_running: &[(String, Option<u32>)]) -> String {
        not_running
            .iter()
            .map(|(svc, st)| format!("{svc} (state {st:?})"))
            .collect::<Vec<_>>()
            .join(", ")
    }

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedStopOutput<T> {
    pub value: T,
    pub restart: RestartOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedStopError<E> {
    RestartDisallowed,
    NotInstalled(String),
    Disabled(String),
    ConfigQueryFailed {
        service: String,
        error: String,
    },
    StopFailed {
        error: String,
        restart: RestartOutcome,
    },
    WorkFailed {
        error: E,
        restart: RestartOutcome,
    },
}

impl ScopedStopError<String> {
    pub fn format_error(
        self,
        disallowed: &str,
        stop_context: &str,
        restarted_ok: &str,
        restart_hint: &str,
        verify_hint: &str,
    ) -> String {
        let note = |r: &RestartOutcome| r.error_note(restarted_ok, restart_hint, verify_hint);
        match self {
            Self::RestartDisallowed => disallowed.to_string(),
            Self::NotInstalled(svc) => format!("Service '{svc}' is not installed."),
            Self::Disabled(svc) => format!("Service '{svc}' is disabled; re-enable it first."),
            Self::ConfigQueryFailed { error, .. } => error,
            Self::StopFailed { error, restart } => {
                if stop_context.is_empty() {
                    format!("{error}. {}", note(&restart))
                } else {
                    format!("{error}, {stop_context}. {}", note(&restart))
                }
            }
            Self::WorkFailed { error, restart } => format!("{error} {}", note(&restart)),
        }
    }
}

// Normal Ok/Err paths call `restart_sync` inline; `Drop` only runs on async cancellation.
struct StartAgain {
    runner: Arc<dyn CommandRunner>,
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

    // Stop dependents explicitly because `net stop` prompts (Y/N) on stdin, which is NUL.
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

    async fn stop_one(&mut self, service: &str) -> Result<Option<u32>, String> {
        self.stopped.push(service.to_string());
        let _ = self
            .runner
            .run("net.exe", &["stop", service], NET_SERVICE_TIMEOUT)
            .await;
        state(&*self.runner, service).await
    }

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
                Ok(st) if !st.is_some_and(is_running_state) => not_running.push((service, st)),
                Err(err) if verify_error.is_none() => verify_error = Some(err),
                _ => {}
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

/// Stop `services` (and running dependents), run `work`, then synchronously restart them in LIFO order.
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
        Ok(value) => Ok(ScopedStopOutput {
            value,
            restart: guard.restart_sync().await,
        }),
        Err(error) => Err(ScopedStopError::WorkFailed {
            error,
            restart: guard.restart_sync().await,
        }),
    }
}

static STARTING_AGAIN: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());
pub const START_AGAIN_LIMIT: Duration = Duration::from_secs(120);

/// Wait up to `limit` for restart tasks spawned by cancelled `with_stopped_services` calls.
pub async fn started_again(limit: Duration) {
    let pending = STARTING_AGAIN
        .lock()
        .map(|mut pending| std::mem::take(&mut *pending))
        .unwrap_or_default();
    let _ = tokio::time::timeout(limit, async {
        for task in pending {
            let _ = task.await;
        }
    })
    .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartAfterEnable {
    Skip,
    IfAllowed(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableStartOutcome {
    NotRequested,
    SkippedByPolicy,
    Running(u32),
    NotRunning(Option<u32>),
    StateUnverified(String),
}

impl EnableStartOutcome {
    pub fn format_summary(&self, enabled_msg: &str, not_running_hint: &str) -> String {
        match self {
            Self::NotRequested => format!("{enabled_msg}."),
            Self::SkippedByPolicy => format!(
                "{enabled_msg}. Starting it was skipped because 'Restart services automatically' is off in the settings."
            ),
            Self::Running(_) => format!("{enabled_msg} and started."),
            Self::NotRunning(state) => {
                let why = match state {
                    Some(SERVICE_STOPPED) => "it is stopped".to_string(),
                    Some(other) => format!("state {other}"),
                    None => "its state is unknown".to_string(),
                };
                format!("{enabled_msg}, but it did not start ({why}). {not_running_hint}")
            }
            Self::StateUnverified(err) => format!(
                "{enabled_msg}; whether it started could not be checked: {err}. {not_running_hint}"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableOutcome {
    pub start_type: u32,
    pub start: EnableStartOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableError {
    ConfigFailed(String),
    ReadbackFailed(String),
    ServiceMissing,
    StillDisabled,
}

impl EnableError {
    pub fn format_for(self, service: &str) -> String {
        match self {
            Self::ConfigFailed(e) | Self::ReadbackFailed(e) => e,
            Self::StillDisabled => format!(
                "Windows accepted the change but '{service}' is still disabled - a group policy may enforce it"
            ),
            Self::ServiceMissing => format!(
                "Windows accepted the change for '{service}' but its start type could not be verified (service not found)"
            ),
        }
    }
}

/// Re-enable a service: `sc config` -> `sc qc` read-back -> conditional `net start` -> `sc query` read-back.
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
        .map_err(|e| EnableError::ConfigFailed(e.into()))?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    AllowStart,
    DisallowImmediate,
    AllowOnlyIfAlreadyRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartPoll {
    pub max_polls: usize,
    pub interval: Duration,
}

impl StartPoll {
    pub const IMMEDIATE: Self = Self {
        max_polls: 0,
        interval: Duration::ZERO,
    };
    pub const WAIT_RUNNING: Self = Self {
        max_polls: 20,
        interval: Duration::from_millis(500),
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnsureRunningOptions {
    pub policy: RestartPolicy,
    pub poll: StartPoll,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsureRunningOutcome {
    AlreadyRunning(ServiceStatus),
    Started(ServiceStatus),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsureRunningError {
    RestartDisallowed,
    NotInstalled,
    Disabled,
    QueryFailed(String),
    StartCommandError(String),
    VerifyFailed(String),
    Disappeared,
    DidNotStart {
        status: ServiceStatus,
        start_output: CmdOutput,
    },
}

impl EnsureRunningError {
    pub fn format_for(
        self,
        label: &str,
        disallowed_msg: &str,
        disabled_hint: &str,
        did_not_start_hint: &str,
    ) -> String {
        let tail = |h: &str| {
            if h.is_empty() {
                String::new()
            } else {
                format!(" {h}")
            }
        };
        match self {
            Self::RestartDisallowed => disallowed_msg.to_string(),
            Self::NotInstalled => format!("{label} is not installed - nothing was changed."),
            Self::Disabled => format!(
                "{label} is disabled (START_TYPE {SERVICE_DISABLED}) and cannot be started.{} Nothing was changed.",
                tail(disabled_hint)
            ),
            Self::QueryFailed(e) | Self::StartCommandError(e) => e,
            Self::VerifyFailed(e) => {
                format!("Attempted to start {label}, but its state could not be verified: {e}")
            }
            Self::Disappeared => {
                format!("Attempted to start {label}, but the service disappeared.")
            }
            Self::DidNotStart {
                status,
                start_output,
            } => format!(
                "{label} did not start (STATE {}, WIN32_EXIT_CODE {}){}.{}",
                status.state,
                status.exit_code,
                format_start_output_detail(&start_output),
                tail(did_not_start_hint)
            ),
        }
    }
}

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

/// Ensure a non-disabled service is running, respecting `options.policy` and `options.poll`.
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
        .map_err(|e| EnsureRunningError::StartCommandError(e.into()))?;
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
        ) -> Result<CmdOutput, crate::utils::error::OpError> {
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
                    .ok_or_else(|| {
                        crate::utils::error::OpError::other(format!(
                            "no sc enumdepend output for {service}"
                        ))
                    }),
                _ => Err(crate::utils::error::OpError::other(format!(
                    "ServiceManager does not know '{command}'"
                ))),
            }
        }

        async fn run_streaming(
            &self,
            program: &str,
            args: &[&str],
            _log_tx: Option<Sender<String>>,
            timeout: Duration,
        ) -> Result<CmdOutput, crate::utils::error::OpError> {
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
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use test_support::ServiceManager;

    const QC_DISABLED: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_disabled.bin");
    const QC_DEMAND: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_demand.bin");
    const QUERY_OF_DISABLED: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_query_disabled_service.bin");
    const QC_CMSERVICE: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_cmservice.bin");
    const QC_HVSERVICE: &[u8] = include_bytes!("../../tests/fixtures/console/sc_qc_hvservice.bin");
    const QC_GROUP: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_qc_group_dependency.bin");
    const QC_MISSING: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_qc_not_installed_de.bin");
    const SERVICE_LIST: &[u8] =
        include_bytes!("../../tests/fixtures/console/sc_query_service_list.bin");

    #[test]
    fn parses_real_sc_qc_and_query_fixtures() {
        assert_eq!(
            parse_start_type(&decode_output(QC_DISABLED)),
            Some(SERVICE_DISABLED)
        );
        assert_eq!(parse_start_type(&decode_output(QC_DEMAND)), Some(3));
        assert_eq!(parse_start_type(&decode_output(QUERY_OF_DISABLED)), None);
        assert_eq!(
            parse_state(&decode_output(QUERY_OF_DISABLED)),
            Some(SERVICE_STOPPED)
        );
        assert_eq!(parse_state(&decode_output(QC_DEMAND)), None);

        let cm = parse_config(&decode_output(QC_CMSERVICE)).unwrap();
        assert_eq!(cm.dependencies, ["rpcss", "vmcompute", "hvhost"]);
        assert!(!cm.is_driver() && cm.service_type == 0x20);
        assert!(
            parse_config(&decode_output(QC_HVSERVICE))
                .unwrap()
                .is_driver()
        );
        let fs = parse_config(&decode_output(QC_GROUP)).unwrap();
        assert!(fs.is_driver() && fs.dependencies.is_empty());
        assert_eq!(parse_config(&decode_output(QC_MISSING)), None);

        let list = parse_status_list(&decode_output(SERVICE_LIST));
        assert_eq!(list.len(), 268);
        let a = list.iter().find(|s| s.name == "WinMedicChainA").unwrap();
        assert_eq!(
            (a.state, a.exit_code),
            (SERVICE_STOPPED, ERROR_SERVICE_DEPENDENCY_FAIL)
        );
        assert!(list.iter().all(|s| s.state != 0));
    }

    #[tokio::test]
    async fn start_type_status_dependents_and_start_again() {
        let m = MockCommandRunner::new();
        m.add_response(
            "enumdepend cryptsvc",
            CmdOutput::ok(test_support::enumdepend_cryptsvc_running()),
        );
        m.add_response(
            "enumdepend spooler",
            CmdOutput::ok(test_support::enumdepend_spooler()),
        );
        m.add_response("enumdepend bad", CmdOutput::failed(234, ""));
        m.add_response(
            "qc miss",
            CmdOutput::with_output(ERROR_SERVICE_DOES_NOT_EXIST, decode_output(QC_MISSING), ""),
        );
        m.add_response(
            "qc ok",
            CmdOutput::ok(test_support::sc_qc_output("Dhcp", 2)),
        );
        m.add_response("qc deny", CmdOutput::failed(5, "denied"));
        m.add_response(
            "query miss",
            CmdOutput::failed(ERROR_SERVICE_DOES_NOT_EXIST, ""),
        );
        m.add_response(
            "query ok",
            CmdOutput::ok(test_support::sc_query_output("ok", SERVICE_RUNNING)),
        );
        m.add_response("query bad", CmdOutput::ok("SERVICE_NAME: bad\r\n"));

        let names: Vec<_> = running_dependents(&m, "cryptsvc")
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["IsolationSession", "applockerfltr", "AppIDSvc"]);
        assert!(running_dependents(&m, "spooler").await.unwrap().is_empty());
        assert!(running_dependents(&m, "bad").await.is_err());
        assert_eq!(start_type(&m, "miss").await, Ok(None));
        assert_eq!(start_type(&m, "ok").await, Ok(Some(SERVICE_AUTO_START)));
        assert!(start_type(&m, "deny").await.is_err());
        assert_eq!(status(&m, "miss").await, Ok(None));
        assert_eq!(
            status(&m, "ok").await.unwrap().unwrap().state,
            SERVICE_RUNNING
        );
        assert!(status(&m, "bad").await.is_err());

        let mgr = Arc::new(
            ServiceManager::running(&["spooler"])
                .enumdepend("spooler", test_support::enumdepend_none()),
        );
        let mut sa = StartAgain::new(mgr.clone());
        sa.stop("spooler").await.unwrap();
        assert!(!mgr.runs("spooler"));
        drop(sa);
        started_again(Duration::from_secs(30)).await;
        assert!(mgr.runs("spooler"));
    }

    #[tokio::test]
    async fn with_stopped_services_policy_prechecks_and_inline_restart() {
        let on = ScopedStopPolicy {
            auto_restart_services: true,
            require_enabled: true,
        };
        let off = ScopedStopPolicy {
            auto_restart_services: false,
            require_enabled: true,
        };
        let denied = Arc::new(
            ServiceManager::running(&["wuauserv"])
                .enumdepend("wuauserv", test_support::enumdepend_none()),
        );
        assert_eq!(
            with_stopped_services(denied.clone(), &["wuauserv"], off, || async {
                Ok::<(), ()>(())
            })
            .await,
            Err(ScopedStopError::RestartDisallowed)
        );
        assert!(denied.executed().is_empty());

        for scm in [
            ServiceManager::empty().not_installed("WSearch"),
            ServiceManager::empty().with_start_type("WSearch", SERVICE_DISABLED),
            ServiceManager::empty().fail_qc("WSearch", 5),
        ] {
            let s = Arc::new(scm);
            assert!(
                with_stopped_services(s.clone(), &["WSearch"], on, || async { Ok::<(), ()>(()) })
                    .await
                    .is_err()
            );
            assert!(s.net_commands().is_empty());
        }

        let s = Arc::new(
            ServiceManager::running(&[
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
        );
        let err = with_stopped_services(s.clone(), &["wuauserv", "cryptsvc"], on, || async {
            Err::<u32, &str>("boom")
        })
        .await
        .unwrap_err();
        assert_eq!(
            err,
            ScopedStopError::WorkFailed {
                error: "boom",
                restart: RestartOutcome::AllRunning
            }
        );
        assert!(s.runs("wuauserv") && s.runs("cryptsvc") && s.runs("AppIDSvc"));

        let rs = Arc::new(
            ServiceManager::running(&["wuauserv", "bits"])
                .refuse_start("bits", 1068)
                .enumdepend("wuauserv", test_support::enumdepend_none())
                .enumdepend("bits", test_support::enumdepend_none()),
        );
        let out = with_stopped_services(
            rs.clone(),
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
            RestartOutcome::NotRunning(vec![("bits".into(), Some(SERVICE_STOPPED))])
        );
        assert!(rs.runs("wuauserv"));
    }

    #[tokio::test]
    async fn enable_service_and_ensure_running_safety_contracts() {
        for (mode, after, refuse, st, out_w) in [
            (
                StartMode::Auto,
                StartAfterEnable::IfAllowed(true),
                false,
                SERVICE_AUTO_START,
                EnableStartOutcome::Running(SERVICE_RUNNING),
            ),
            (
                StartMode::Auto,
                StartAfterEnable::IfAllowed(true),
                true,
                SERVICE_AUTO_START,
                EnableStartOutcome::NotRunning(Some(SERVICE_STOPPED)),
            ),
            (
                StartMode::Auto,
                StartAfterEnable::IfAllowed(false),
                false,
                SERVICE_AUTO_START,
                EnableStartOutcome::SkippedByPolicy,
            ),
            (
                StartMode::Demand,
                StartAfterEnable::Skip,
                false,
                SERVICE_DEMAND_START,
                EnableStartOutcome::NotRequested,
            ),
        ] {
            let mut scm = ServiceManager::empty().with_start_type("Dhcp", SERVICE_DISABLED);
            if refuse {
                scm = scm.refuse_start("Dhcp", 1068);
            }
            let out = enable_service(&scm, "Dhcp", mode, after).await.unwrap();
            assert_eq!((out.start_type, out.start), (st, out_w));
        }
        for scm in [
            ServiceManager::empty().fail_config("vss", 5),
            ServiceManager::empty()
                .with_start_type("vss", SERVICE_DISABLED)
                .policy_locked("vss"),
            ServiceManager::empty().not_installed("vss"),
            ServiceManager::empty().fail_qc("vss", 5),
        ] {
            assert!(
                enable_service(
                    &scm,
                    "vss",
                    StartMode::Demand,
                    StartAfterEnable::IfAllowed(true)
                )
                .await
                .is_err()
            );
            assert!(scm.net_commands().is_empty());
        }
        let fast = StartPoll {
            max_polls: 5,
            interval: Duration::ZERO,
        };
        let opt = |p| EnsureRunningOptions {
            policy: p,
            poll: fast,
        };
        let dis = ServiceManager::empty().with_start_type("A", 2);
        assert_eq!(
            ensure_running(&dis, "A", opt(RestartPolicy::DisallowImmediate)).await,
            Err(EnsureRunningError::RestartDisallowed)
        );
        let run = ServiceManager::running(&["W"]);
        assert!(matches!(
            ensure_running(&run, "W", opt(RestartPolicy::AllowOnlyIfAlreadyRunning)).await,
            Ok(EnsureRunningOutcome::AlreadyRunning(_))
        ));
        let pend = ServiceManager::empty()
            .with_start_type("W", SERVICE_DEMAND_START)
            .start_pending_polls("W", 2);
        assert!(matches!(
            ensure_running(&pend, "W", opt(RestartPolicy::AllowStart)).await,
            Ok(EnsureRunningOutcome::Started(_))
        ));
        let refu = ServiceManager::empty()
            .with_start_type("A", SERVICE_AUTO_START)
            .refuse_start("A", 1068);
        assert!(matches!(
            ensure_running(&refu, "A", opt(RestartPolicy::AllowStart)).await,
            Err(EnsureRunningError::DidNotStart { .. })
        ));
    }
}
