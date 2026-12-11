//! Why a service cannot start: the services it depends on, followed down to
//! the drivers, and the devices bound to those drivers.
//!
//! On the development PC the Container Manager Service did not start
//! because the HV Host Service it depends on stopped with error 31, and
//! HvHost stopped because the device its driver serves was disabled. Each
//! symptom was in a different place - a service error, an event, Device
//! Manager - and the chain linking them took hours to find.
//!
//! Only what the service configuration says counts (`DependOnService`, as
//! `sc qc` prints it), never the text of an event, and devices are judged by
//! their problem code.
//!
//! A chain also ends at a driver that is switched off (`START_TYPE` 4) and
//! not loaded, when the service above it stopped with 1068: see
//! [`DriverOff`].

use crate::utils::cmd::CommandRunner;
use crate::utils::pnp::{PnpDevice, meaning};
use crate::utils::service::{
    self, ERROR_SERVICE_DEPENDENCY_FAIL, ERROR_SERVICE_NEVER_STARTED, SERVICE_DISABLED,
    SERVICE_RUNNING, SERVICE_STOPPED, ServiceConfig, ServiceStatus,
};
use std::collections::HashMap;
use std::time::Duration;

/// How many services deep a chain is followed. The longest one Windows sets
/// up for itself here is three (CmService, HvHost, the hvservice driver).
const MAX_DEPTH: usize = 6;

/// `CM_PROB_DISABLED`.
const DEVICE_DISABLED: u32 = 22;

/// A service in a chain and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub display_name: String,
    pub exit_code: u32,
}

impl Link {
    fn from_status(status: &ServiceStatus) -> Self {
        Self {
            name: status.name.clone(),
            display_name: status.display_name.clone(),
            exit_code: status.exit_code,
        }
    }

    /// `HV-Hostdienst (HvHost)`: the name the user knows, in the display
    /// language, and the one that is the same everywhere.
    fn label(&self) -> String {
        if self.display_name.is_empty() || self.display_name.eq_ignore_ascii_case(&self.name) {
            self.name.clone()
        } else {
            format!("{} ({})", self.display_name, self.name)
        }
    }
}

/// A service that cannot start, the services between it and a driver, and
/// the device of that driver whose problem is the cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// From the service that cannot start down to the one that depends on
    /// the driver.
    pub services: Vec<Link>,
    pub driver: String,
    pub device: PnpDevice,
}

impl Chain {
    /// `Container-Manager-Dienst (CmService) cannot start: HV-Hostdienst
    /// (HvHost) failed (exit code 31) because the device 'Microsoft
    /// Hypervisor Service' is disabled.`, with `device_name` for the device.
    pub fn sentence(&self, device_name: &str) -> String {
        let problem = match self.device.problem {
            DEVICE_DISABLED => "is disabled".to_string(),
            code => format!("reports problem code {code}: {}", meaning(code)),
        };
        format!(
            "{} because the device '{device_name}' {problem}.",
            how_they_ended(&self.services)
        )
    }

    /// The service the chain starts with.
    pub fn head(&self) -> &Link {
        &self.services[0]
    }

    /// The chain for technical details: each service with its exit code,
    /// the driver and the device.
    pub fn details(&self) -> String {
        format!(
            "Service chain: {} -> driver {} -> device {} (problem code {})",
            with_exit_codes(&self.services),
            self.driver,
            self.device.instance_id,
            self.device.problem
        )
    }
}

/// `A cannot start: B failed (exit code 31)`: the services of a chain, each
/// with how it ended.
fn how_they_ended(services: &[Link]) -> String {
    services
        .iter()
        .map(|link| match link.exit_code {
            ERROR_SERVICE_DEPENDENCY_FAIL => format!("{} cannot start", link.label()),
            ERROR_SERVICE_NEVER_STARTED => format!("{} did not start", link.label()),
            0 => format!("{} is stopped", link.label()),
            code => format!("{} failed (exit code {code})", link.label()),
        })
        .collect::<Vec<_>>()
        .join(": ")
}

/// `A (exit code 1068) -> B (exit code 31)`, for technical details.
fn with_exit_codes(services: &[Link]) -> String {
    services
        .iter()
        .map(|link| format!("{} (exit code {})", link.name, link.exit_code))
        .collect::<Vec<_>>()
        .join(" -> ")
}

/// A service that cannot start because a driver it depends on is switched
/// off, with the services between them (#141).
///
/// Windows ships drivers switched off (`cdfs` in Windows Sandbox, seven on
/// the development PC), so a switched-off driver alone says nothing. It ends
/// a chain only when all of this holds:
/// - its `START_TYPE` is 4, a number in every display language,
/// - it is not loaded: a driver switched off while it runs stays loaded
///   until Windows restarts, and its dependents start,
/// - the service that depends on it stopped with 1068, "the dependency
///   service or group failed to start", which is what Windows leaves on a
///   service after such a start (seen in Windows Sandbox, 26100.9974, on
///   2026-11-13; a service that was never asked to start shows 1077),
/// - no device of the driver reports a problem: that device is the cause
///   then, and has a [`Chain`] of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverOff {
    /// From the service that cannot start down to the one that depends on
    /// the driver.
    pub services: Vec<Link>,
    /// The driver's service name, `cdfs`.
    pub driver: String,
    /// `CD/DVD File System Reader`; empty when `sc` printed none.
    pub display_name: String,
}

impl DriverOff {
    /// The service the chain starts with.
    pub fn head(&self) -> &Link {
        &self.services[0]
    }

    /// `CD/DVD File System Reader (cdfs)`, or the service name alone.
    pub fn driver_label(&self) -> String {
        if self.display_name.is_empty() || self.display_name.eq_ignore_ascii_case(&self.driver) {
            self.driver.clone()
        } else {
            format!("{} ({})", self.display_name, self.driver)
        }
    }

    /// `Windows-Zeitgeber (W32Time) cannot start because the driver 'CD/DVD
    /// File System Reader (cdfs)' is switched off.`
    pub fn sentence(&self) -> String {
        format!(
            "{} because the driver '{}' is switched off.",
            how_they_ended(&self.services),
            self.driver_label()
        )
    }

    /// The chain for technical details: each service with its exit code,
    /// and the driver with its start type.
    pub fn details(&self) -> String {
        format!(
            "Service chain: {} -> driver {} (START_TYPE {SERVICE_DISABLED}, switched off; not loaded)",
            with_exit_codes(&self.services),
            self.driver
        )
    }
}

/// What explains the services that stopped with an error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Failing {
    /// The chains that end at a device with a problem.
    pub chains: Vec<Chain>,
    /// The chains that end at a driver that is switched off.
    pub drivers_off: Vec<DriverOff>,
}

/// The services Windows lists, by state, and each one's configuration once
/// it has been asked for.
struct Walker<'a> {
    runner: &'a dyn CommandRunner,
    statuses: &'a [ServiceStatus],
    devices: &'a [PnpDevice],
    configs: HashMap<String, Option<ServiceConfig>>,
    stopped_drivers: HashMap<String, bool>,
    check_drivers_off: bool,
}

impl Walker<'_> {
    fn status(&self, name: &str) -> Option<&ServiceStatus> {
        self.statuses
            .iter()
            .find(|status| status.name.eq_ignore_ascii_case(name))
    }

    /// `sc qc` of `name`, asked once. `None` for a service that does not
    /// exist or that `sc` may not read: a chain through it is not followed.
    async fn config(&mut self, name: &str) -> Option<ServiceConfig> {
        let key = name.to_ascii_lowercase();
        if let Some(known) = self.configs.get(&key) {
            return known.clone();
        }
        let config = self
            .runner
            .run("sc.exe", &["qc", name], Duration::from_secs(8))
            .await
            .ok()
            .and_then(|out| service::parse_config(&out.stdout));
        self.configs.insert(key, config.clone());
        config
    }

    /// Whether the driver `name` is not loaded, as `sc query` says, asked once.
    /// A driver `sc` does not answer for is not known to be stopped.
    async fn stopped(&mut self, name: &str) -> bool {
        let key = name.to_ascii_lowercase();
        if let Some(&known) = self.stopped_drivers.get(&key) {
            return known;
        }
        let is_stopped = service::state(self.runner, name).await == Ok(Some(SERVICE_STOPPED));
        self.stopped_drivers.insert(key, is_stopped);
        is_stopped
    }

    /// Every chain from `start` down to a driver whose device has a problem,
    /// or that is switched off: added to `found`.
    async fn chains_from(&mut self, start: Link, found: &mut Failing) {
        let mut pending = vec![vec![start]];
        while let Some(path) = pending.pop() {
            let current = &path[path.len() - 1].name;
            let Some(config) = self.config(current).await else {
                continue;
            };
            for dependency in config.dependencies {
                if path
                    .iter()
                    .any(|link| link.name.eq_ignore_ascii_case(&dependency))
                {
                    // A cycle.
                    continue;
                }
                match self.status(&dependency) {
                    // A service that runs is not why its dependents stopped.
                    Some(status) if status.state == SERVICE_RUNNING => continue,
                    Some(status) => {
                        if path.len() < MAX_DEPTH {
                            let mut longer = path.clone();
                            longer.push(Link::from_status(status));
                            pending.push(longer);
                        }
                        continue;
                    }
                    // Not in the list of Win32 services: a driver, or none.
                    None => {}
                }
                let Some(driver) = self.config(&dependency).await else {
                    continue;
                };
                if !driver.is_driver() {
                    continue;
                }
                let mut a_device_explains_it = false;
                for device in self.devices.iter().filter(|device| {
                    device.problem != 0 && device.service.eq_ignore_ascii_case(&dependency)
                }) {
                    a_device_explains_it = true;
                    found.chains.push(Chain {
                        services: path.clone(),
                        driver: dependency.clone(),
                        device: device.clone(),
                    });
                }
                // See `DriverOff` for why each of these is asked.
                if self.check_drivers_off
                    && !a_device_explains_it
                    && driver.start_type == Some(SERVICE_DISABLED)
                    && path[path.len() - 1].exit_code == ERROR_SERVICE_DEPENDENCY_FAIL
                    && self.stopped(&dependency).await
                {
                    found.drivers_off.push(DriverOff {
                        services: path.clone(),
                        driver: dependency.clone(),
                        display_name: driver.display_name.clone(),
                    });
                }
            }
        }
    }
}

/// `sc query` of every Win32 service.
async fn service_statuses(runner: &dyn CommandRunner) -> Result<Vec<ServiceStatus>, String> {
    let out = runner
        .run(
            "sc.exe",
            &["query", "type=", "service", "state=", "all"],
            Duration::from_secs(30),
        )
        .await?;
    let statuses = service::parse_status_list(&out.stdout);
    if !out.success || statuses.is_empty() {
        return Err(format!(
            "sc query listed no services (exit code {:?})",
            out.exit_code
        ));
    }
    Ok(statuses)
}

/// The chains to a device with a problem among [`failing`]'s. Without such
/// a device nothing is asked at all.
pub async fn failing_chains(
    runner: &dyn CommandRunner,
    devices: &[PnpDevice],
) -> Result<Vec<Chain>, String> {
    if !devices.iter().any(|device| device.problem != 0) {
        return Ok(Vec::new());
    }
    Ok(failing(runner, devices).await?.chains)
}

/// Every chain that explains a service which stopped with an error: stopped,
/// with an exit code other than 0 and 1077 ("never started"). A chain that
/// is the end of a longer one is left out, so CmService's chain through
/// HvHost stands for HvHost's own.
pub async fn failing(runner: &dyn CommandRunner, devices: &[PnpDevice]) -> Result<Failing, String> {
    let statuses = service_statuses(runner).await?;
    let mut walker = Walker {
        runner,
        statuses: &statuses,
        devices,
        configs: HashMap::new(),
        stopped_drivers: HashMap::new(),
        check_drivers_off: true,
    };
    let mut found = Failing::default();
    for status in statuses.iter().filter(|status| {
        status.state == SERVICE_STOPPED
            && !matches!(status.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED)
    }) {
        walker
            .chains_from(Link::from_status(status), &mut found)
            .await;
    }
    Ok(Failing {
        chains: without_tails(found.chains),
        drivers_off: without_driver_tails(found.drivers_off),
    })
}

/// The chains from the service `name`, whatever its exit code: for a service
/// something else waits for. Empty while it runs.
pub async fn chains_from_service(
    runner: &dyn CommandRunner,
    devices: &[PnpDevice],
    name: &str,
) -> Result<Vec<Chain>, String> {
    let statuses = service_statuses(runner).await?;
    let Some(status) = statuses
        .iter()
        .find(|status| status.name.eq_ignore_ascii_case(name))
    else {
        return Ok(Vec::new());
    };
    if status.state == SERVICE_RUNNING {
        return Ok(Vec::new());
    }
    let mut walker = Walker {
        runner,
        statuses: &statuses,
        devices,
        configs: HashMap::new(),
        stopped_drivers: HashMap::new(),
        check_drivers_off: false,
    };
    let mut found = Failing::default();
    walker
        .chains_from(Link::from_status(status), &mut found)
        .await;
    Ok(without_tails(found.chains))
}

/// `chains` without those whose services are the end of another chain's to
/// the same device.
fn without_tails(chains: Vec<Chain>) -> Vec<Chain> {
    let is_tail = |chain: &Chain, of: &Chain| {
        of.services.len() > chain.services.len()
            && of.device.instance_id == chain.device.instance_id
            && of.services[of.services.len() - chain.services.len()..] == chain.services[..]
    };
    let mut kept: Vec<Chain> = chains
        .iter()
        .filter(|chain| !chains.iter().any(|other| is_tail(chain, other)))
        .cloned()
        .collect();
    kept.sort_by(|a, b| {
        a.services
            .iter()
            .map(|l| (l.name.as_str(), l.exit_code))
            .cmp(b.services.iter().map(|l| (l.name.as_str(), l.exit_code)))
            .then_with(|| a.driver.cmp(&b.driver))
            .then_with(|| a.device.instance_id.cmp(&b.device.instance_id))
    });
    kept.dedup();
    kept
}

/// [`without_tails`] for the chains that end at a switched-off driver.
fn without_driver_tails(chains: Vec<DriverOff>) -> Vec<DriverOff> {
    let is_tail = |chain: &DriverOff, of: &DriverOff| {
        of.services.len() > chain.services.len()
            && of.driver.eq_ignore_ascii_case(&chain.driver)
            && of.services[of.services.len() - chain.services.len()..] == chain.services[..]
    };
    let mut kept: Vec<DriverOff> = chains
        .iter()
        .filter(|chain| !chains.iter().any(|other| is_tail(chain, other)))
        .cloned()
        .collect();
    kept.sort_by(|a, b| {
        a.services
            .iter()
            .map(|l| (l.name.as_str(), l.exit_code))
            .cmp(b.services.iter().map(|l| (l.name.as_str(), l.exit_code)))
            .then_with(|| a.driver.cmp(&b.driver))
    });
    kept.dedup();
    kept
}

/// Captured `sc` output of the services in the development PC's chain, for
/// the tests of the modules that report it.
#[cfg(test)]
pub(crate) mod test_support {
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::service::test_support::sc_query_list;

    // `sc qc` on the development PC, 2026-10-09, as Windows sets these up:
    // CmService depends on rpcss, vmcompute and hvhost, HvHost on the
    // driver hvservice, vmcompute on rpcss and three drivers.
    pub const QC_CMSERVICE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_cmservice.bin");
    pub const QC_HVHOST: &[u8] = include_bytes!("../../../tests/fixtures/console/sc_qc_hvhost.bin");
    pub const QC_HVSERVICE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_hvservice.bin");
    pub const QC_VMCOMPUTE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_vmcompute.bin");
    pub const QC_MISSING: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_not_installed_de.bin");

    // Windows Sandbox (26100.9974, German) on 2026-11-13, for #141: W32Time
    // made to depend on the driver cdfs, which Windows ships switched off
    // there, and asked to start. `sc start` failed with 1068.
    const QC_DRIVER_OFF: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_driver_disabled.bin");
    const QUERY_DRIVER_OFF: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_query_driver_disabled.bin");
    const QC_WAITS_FOR_DRIVER: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_depends_on_disabled_driver.bin");
    pub const QUERY_WAITS_FOR_DRIVER: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_query_depends_on_disabled_driver.bin");

    /// `sc qc cdfs` there: a file system driver, `START_TYPE` 4.
    pub fn qc_driver_off() -> String {
        decode_output(QC_DRIVER_OFF)
    }

    /// `sc query cdfs` there: stopped.
    pub fn query_driver_off() -> String {
        decode_output(QUERY_DRIVER_OFF)
    }

    /// The sandbox's services as far as the chain goes: W32Time stopped
    /// with `exit_code` (1068 after the failed start, 1077 before it) and
    /// depending on cdfs, for which `sc` prints `qc_cdfs` and `query_cdfs`.
    pub fn waits_for_driver(
        exit_code: u32,
        qc_cdfs: String,
        query_cdfs: String,
    ) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "query type= service",
            CmdOutput::ok(sc_query_list(&[(
                "W32Time",
                "Windows-Zeitgeber",
                1,
                exit_code,
            )])),
        );
        mock.add_response(
            "qc W32Time",
            CmdOutput::ok(decode_output(QC_WAITS_FOR_DRIVER)),
        );
        mock.add_response("qc cdfs", CmdOutput::ok(qc_cdfs));
        mock.add_response("query cdfs", CmdOutput::ok(query_cdfs));
        mock
    }

    /// The sandbox as captured: W32Time waits for the switched-off cdfs.
    pub fn waits_for_a_switched_off_driver() -> MockCommandRunner {
        waits_for_driver(1068, qc_driver_off(), query_driver_off())
    }

    /// The captured `sc qc` of HvHost as `name`, depending on `on`.
    pub fn depends_on(name: &str, on: &[&str]) -> CmdOutput {
        CmdOutput::ok(decode_output(QC_HVHOST).replace("HvHost", name).replace(
            "DEPENDENCIES       : hvservice",
            &format!(
                "DEPENDENCIES       : {}",
                on.join("\r\n                           : ")
            ),
        ))
    }

    /// `services` as `sc query` lists them, with the captured `sc qc` of
    /// CmService, HvHost, vmcompute and their drivers.
    pub fn listing(services: &[(&str, &str, u32, u32)]) -> MockCommandRunner {
        let mock = MockCommandRunner::new();
        mock.add_response(
            "query type= service",
            CmdOutput::ok(sc_query_list(services)),
        );
        mock.add_response("qc CmService", CmdOutput::ok(decode_output(QC_CMSERVICE)));
        for name in ["HvHost", "hvhost"] {
            mock.add_response(
                format!("qc {name}"),
                CmdOutput::ok(decode_output(QC_HVHOST)),
            );
        }
        mock.add_response("qc vmcompute", CmdOutput::ok(decode_output(QC_VMCOMPUTE)));
        mock.add_response("qc hvservice", CmdOutput::ok(decode_output(QC_HVSERVICE)));
        // vmcompute's drivers: the captured `sc qc` of a driver, renamed.
        for name in ["wcifs", "hvsocketcontrol", "condrv"] {
            mock.add_response(
                format!("qc {name}"),
                CmdOutput::ok(decode_output(QC_HVSERVICE).replace("hvservice", name)),
            );
        }
        mock
    }

    /// The services as they were on the development PC on 2026-10-08:
    /// CmService could not start because HvHost stopped with `hvhost_exit`.
    pub fn dev_pc_services(hvhost_exit: u32) -> MockCommandRunner {
        listing(&[
            ("ALG", "Gatewaydienst auf Anwendungsebene", 1, 1077),
            ("CmService", "Container-Manager-Dienst", 1, 1068),
            ("HvHost", "HV-Hostdienst", 1, hvhost_exit),
            ("RpcSs", "Remoteprozeduraufruf (RPC)", 4, 0),
            ("vmcompute", "Hyper-V-Hostserverdienst", 1, 1077),
        ])
    }
}

#[cfg(test)]
#[path = "service_chain_tests.rs"]
mod tests;
