//! Reading a service's start type through `sc qc`.
//!
//! `sc query` reports whether a service is running, never how it starts, so a
//! check that looked for "disabled" in its output could not fire: a disabled
//! Windows Update or VSS service went unreported on every machine. `sc qc`
//! does report the start type, and as a number — its field names are the same
//! in every display language and the number is the value Windows stores, so
//! nothing here depends on the language.

use crate::utils::cmd::CommandRunner;
use std::sync::Arc;
use std::time::Duration;

/// `START_TYPE` 2: Windows starts the service at boot.
pub const SERVICE_AUTO_START: u32 = 2;
/// `START_TYPE` 4: the service cannot be started, not even on demand.
pub const SERVICE_DISABLED: u32 = 4;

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
        .run("sc.exe", &["query", service], Duration::from_secs(8))
        .await?;
    Ok(parse_state(&out.stdout))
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
        .run("sc.exe", &["qc", service], Duration::from_secs(8))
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
            Duration::from_secs(8),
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

/// The services a repair stops for a moment. [`Self::stop`] stops one, after
/// the services that depend on it; [`Self::start`] starts them all again, the
/// last stopped first. Dropped before that - a repair that is cancelled, or
/// fails, between stopping a service and starting it again - it starts them
/// itself, through the runner, on the runtime, because a destructor cannot
/// wait.
pub struct StartAgain {
    runner: Arc<dyn CommandRunner>,
    /// In the order they were stopped.
    stopped: Vec<String>,
    armed: bool,
}

impl StartAgain {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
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
    pub async fn stop(&mut self, service: &str) -> Result<(), String> {
        for dependent in running_dependents(&*self.runner, service).await? {
            let state = self.stop_one(&dependent.name).await?;
            if state != Some(SERVICE_STOPPED) {
                return Err(format!(
                    "'{}', which depends on '{service}', did not stop (state {state:?})",
                    dependent.name
                ));
            }
        }
        let state = self.stop_one(service).await?;
        if state != Some(SERVICE_STOPPED) {
            return Err(format!("'{service}' did not stop (state {state:?})"));
        }
        Ok(())
    }

    /// `net stop`, then the state. Recorded first, so that a service that
    /// stops only halfway is started again too.
    async fn stop_one(&mut self, service: &str) -> Result<Option<u32>, String> {
        self.stopped.push(service.to_string());
        let _ = self
            .runner
            .run("net.exe", &["stop", service], Duration::from_secs(60))
            .await;
        state(&*self.runner, service).await
    }

    /// `net start` for each service stopped, the last first, and then its
    /// state. Returns the ones that do not run, with their state.
    pub async fn start(mut self) -> Result<Vec<(String, Option<u32>)>, String> {
        let mut not_running = Vec::new();
        for service in self.stopped.iter().rev() {
            let _ = self
                .runner
                .run("net.exe", &["start", service], Duration::from_secs(60))
                .await;
            let state = state(&*self.runner, service).await?;
            if !matches!(state, Some(SERVICE_RUNNING | SERVICE_START_PENDING)) {
                not_running.push((service.clone(), state));
            }
        }
        self.armed = false;
        Ok(not_running)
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

/// The tasks in which a dropped [`StartAgain`] starts its services again.
static STARTING_AGAIN: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// How long [`started_again`] is given where WinMedic is about to end: each
/// `net start` gets 30 seconds, and the update repairs stop three services
/// and the ones that depend on them.
pub const START_AGAIN_LIMIT: Duration = Duration::from_secs(120);

/// Wait, at most `limit`, until the services a repair left stopped when it
/// ended early have been started again.
///
/// A dropped [`StartAgain`] can only hand that work to the runtime. When the
/// program ends right after - Ctrl+C in a headless run, the window closing -
/// the runtime is gone within milliseconds, the task is dropped with it and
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

    /// The service manager as `net` and `sc` show it to a repair that stops
    /// services. `net stop` refuses while a service that depends on the one
    /// named runs, as captured in Windows Sandbox; `net start` starts only
    /// the one named; `sc enumdepend` prints what it is given for a service.
    pub struct ServiceManager {
        running: Mutex<Vec<String>>,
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
                dependents: Vec::new(),
                enumdepend: Vec::new(),
                executed: Mutex::new(Vec::new()),
            }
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
                    if !self.runs(service) {
                        self.running.lock().unwrap().push(service.to_string());
                    }
                    Ok(CmdOutput::ok(""))
                }
                ("sc.exe", ["query", service]) => {
                    let state = if self.runs(service) { 4 } else { 1 };
                    Ok(CmdOutput::ok(sc_query_output(service, state)))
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
}
