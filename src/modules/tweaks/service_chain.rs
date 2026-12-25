//! Traces services that stopped with errors via `DependOnService` down to problem devices or disabled drivers.

use crate::utils::cmd::CommandRunner;
use crate::utils::pnp::{PnpDevice, meaning};
use crate::utils::service::{
    self, ERROR_SERVICE_DEPENDENCY_FAIL, ERROR_SERVICE_NEVER_STARTED, SERVICE_DISABLED,
    SERVICE_RUNNING, SERVICE_STOPPED, ServiceConfig, ServiceStatus,
};
use std::collections::HashMap;
use std::time::Duration;

const MAX_DEPTH: usize = 6;
const DEVICE_DISABLED: u32 = 22;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub display_name: String,
    pub exit_code: u32,
}

impl Link {
    fn from_status(s: &ServiceStatus) -> Self {
        Self {
            name: s.name.clone(),
            display_name: s.display_name.clone(),
            exit_code: s.exit_code,
        }
    }
    fn label(&self) -> String {
        fmt_label(&self.display_name, &self.name)
    }
}

fn fmt_label(display: &str, name: &str) -> String {
    if display.is_empty() || display.eq_ignore_ascii_case(name) {
        name.to_string()
    } else {
        format!("{display} ({name})")
    }
}

fn how_they_ended(services: &[Link]) -> String {
    services
        .iter()
        .map(|l| match l.exit_code {
            ERROR_SERVICE_DEPENDENCY_FAIL => format!("{} cannot start", l.label()),
            ERROR_SERVICE_NEVER_STARTED => format!("{} did not start", l.label()),
            0 => format!("{} is stopped", l.label()),
            c => format!("{} failed (exit code {c})", l.label()),
        })
        .collect::<Vec<_>>()
        .join(": ")
}

fn with_exit_codes(services: &[Link]) -> String {
    services
        .iter()
        .map(|l| format!("{} (exit code {})", l.name, l.exit_code))
        .collect::<Vec<_>>()
        .join(" -> ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub services: Vec<Link>,
    pub driver: String,
    pub device: PnpDevice,
}

impl Chain {
    pub fn sentence(&self, device_name: &str) -> String {
        let p = match self.device.problem {
            DEVICE_DISABLED => "is disabled".to_string(),
            code => format!("reports problem code {code}: {}", meaning(code)),
        };
        format!(
            "{} because the device '{device_name}' {p}.",
            how_they_ended(&self.services)
        )
    }
    pub fn head(&self) -> &Link {
        &self.services[0]
    }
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

/// Only emitted when the driver is disabled (`START_TYPE=4`), not loaded, has no problem device, and its dependent exited 1068.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverOff {
    pub services: Vec<Link>,
    pub driver: String,
    pub display_name: String,
}

impl DriverOff {
    pub fn head(&self) -> &Link {
        &self.services[0]
    }
    pub fn driver_label(&self) -> String {
        fmt_label(&self.display_name, &self.driver)
    }
    pub fn sentence(&self) -> String {
        format!(
            "{} because the driver '{}' is switched off.",
            how_they_ended(&self.services),
            self.driver_label()
        )
    }
    pub fn details(&self) -> String {
        format!(
            "Service chain: {} -> driver {} (START_TYPE {SERVICE_DISABLED}, switched off; not loaded)",
            with_exit_codes(&self.services),
            self.driver
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Failing {
    pub chains: Vec<Chain>,
    pub drivers_off: Vec<DriverOff>,
}

struct Walker<'a> {
    runner: &'a dyn CommandRunner,
    statuses: &'a [ServiceStatus],
    devices: &'a [PnpDevice],
    configs: HashMap<String, Option<ServiceConfig>>,
    stopped_drivers: HashMap<String, bool>,
    check_drivers_off: bool,
}

impl Walker<'_> {
    async fn config(&mut self, name: &str) -> Option<ServiceConfig> {
        let key = name.to_ascii_lowercase();
        if let Some(known) = self.configs.get(&key) {
            return known.clone();
        }
        let cfg = self
            .runner
            .run("sc.exe", &["qc", name], Duration::from_secs(8))
            .await
            .ok()
            .and_then(|o| service::parse_config(&o.stdout));
        self.configs.insert(key, cfg.clone());
        cfg
    }

    async fn stopped(&mut self, name: &str) -> bool {
        let key = name.to_ascii_lowercase();
        if let Some(&known) = self.stopped_drivers.get(&key) {
            return known;
        }
        let val = service::state(self.runner, name).await == Ok(Some(SERVICE_STOPPED));
        self.stopped_drivers.insert(key, val);
        val
    }

    async fn chains_from(&mut self, start: Link, found: &mut Failing) {
        let mut pending = vec![vec![start]];
        while let Some(path) = pending.pop() {
            let Some(cfg) = self.config(&path[path.len() - 1].name).await else {
                continue;
            };
            for dep in cfg.dependencies {
                if path.iter().any(|l| l.name.eq_ignore_ascii_case(&dep)) {
                    continue;
                }
                if let Some(s) = self
                    .statuses
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(&dep))
                {
                    if s.state != SERVICE_RUNNING && path.len() < MAX_DEPTH {
                        let mut next = path.clone();
                        next.push(Link::from_status(s));
                        pending.push(next);
                    }
                    continue;
                }
                let Some(drv) = self.config(&dep).await.filter(ServiceConfig::is_driver) else {
                    continue;
                };
                let mut dev_hit = false;
                for dev in self
                    .devices
                    .iter()
                    .filter(|d| d.problem != 0 && d.service.eq_ignore_ascii_case(&dep))
                {
                    dev_hit = true;
                    found.chains.push(Chain {
                        services: path.clone(),
                        driver: dep.clone(),
                        device: dev.clone(),
                    });
                }
                if self.check_drivers_off
                    && !dev_hit
                    && drv.start_type == Some(SERVICE_DISABLED)
                    && path[path.len() - 1].exit_code == ERROR_SERVICE_DEPENDENCY_FAIL
                    && self.stopped(&dep).await
                {
                    found.drivers_off.push(DriverOff {
                        services: path.clone(),
                        driver: dep.clone(),
                        display_name: drv.display_name,
                    });
                }
            }
        }
    }
}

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

pub async fn failing_chains(
    runner: &dyn CommandRunner,
    devices: &[PnpDevice],
) -> Result<Vec<Chain>, String> {
    if !devices.iter().any(|d| d.problem != 0) {
        return Ok(Vec::new());
    }
    Ok(failing(runner, devices).await?.chains)
}

pub async fn failing(runner: &dyn CommandRunner, devices: &[PnpDevice]) -> Result<Failing, String> {
    let statuses = service_statuses(runner).await?;
    let mut w = Walker {
        runner,
        statuses: &statuses,
        devices,
        configs: HashMap::new(),
        stopped_drivers: HashMap::new(),
        check_drivers_off: true,
    };
    let mut found = Failing::default();
    for s in statuses.iter().filter(|s| {
        s.state == SERVICE_STOPPED && !matches!(s.exit_code, 0 | ERROR_SERVICE_NEVER_STARTED)
    }) {
        w.chains_from(Link::from_status(s), &mut found).await;
    }
    Ok(Failing {
        chains: without_tails(found.chains),
        drivers_off: without_driver_tails(found.drivers_off),
    })
}

pub async fn chains_from_service(
    runner: &dyn CommandRunner,
    devices: &[PnpDevice],
    name: &str,
) -> Result<Vec<Chain>, String> {
    let statuses = service_statuses(runner).await?;
    let Some(s) = statuses
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name) && s.state != SERVICE_RUNNING)
    else {
        return Ok(Vec::new());
    };
    let mut w = Walker {
        runner,
        statuses: &statuses,
        devices,
        configs: HashMap::new(),
        stopped_drivers: HashMap::new(),
        check_drivers_off: false,
    };
    let mut found = Failing::default();
    w.chains_from(Link::from_status(s), &mut found).await;
    Ok(without_tails(found.chains))
}

fn drop_tails<T: PartialEq + Clone>(
    items: Vec<T>,
    services: impl Fn(&T) -> &[Link],
    same_target: impl Fn(&T, &T) -> bool,
    sort_key: impl Fn(&T) -> (Vec<(&str, u32)>, &str, &str),
) -> Vec<T> {
    let mut kept: Vec<T> = items
        .iter()
        .filter(|c| {
            let cs = services(c);
            !items.iter().any(|o| {
                let os = services(o);
                os.len() > cs.len() && same_target(c, o) && os[os.len() - cs.len()..] == *cs
            })
        })
        .cloned()
        .collect();
    kept.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    kept.dedup();
    kept
}

fn without_tails(chains: Vec<Chain>) -> Vec<Chain> {
    drop_tails(
        chains,
        |c| &c.services,
        |a, b| a.device.instance_id == b.device.instance_id,
        |c| {
            (
                c.services
                    .iter()
                    .map(|l| (l.name.as_str(), l.exit_code))
                    .collect(),
                &c.driver,
                &c.device.instance_id,
            )
        },
    )
}

fn without_driver_tails(chains: Vec<DriverOff>) -> Vec<DriverOff> {
    drop_tails(
        chains,
        |c| &c.services,
        |a, b| a.driver.eq_ignore_ascii_case(&b.driver),
        |c| {
            (
                c.services
                    .iter()
                    .map(|l| (l.name.as_str(), l.exit_code))
                    .collect(),
                &c.driver,
                "",
            )
        },
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::decode_output;
    use crate::utils::service::test_support::sc_query_list;

    pub const QC_CMSERVICE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_cmservice.bin");
    pub const QC_HVHOST: &[u8] = include_bytes!("../../../tests/fixtures/console/sc_qc_hvhost.bin");
    pub const QC_HVSERVICE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_hvservice.bin");
    pub const QC_VMCOMPUTE: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_vmcompute.bin");
    pub const QC_MISSING: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_not_installed_de.bin");
    const QC_DRIVER_OFF: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_driver_disabled.bin");
    const QUERY_DRIVER_OFF: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_query_driver_disabled.bin");
    const QC_WAITS_FOR_DRIVER: &[u8] =
        include_bytes!("../../../tests/fixtures/console/sc_qc_depends_on_disabled_driver.bin");

    pub fn qc_driver_off() -> String {
        decode_output(QC_DRIVER_OFF)
    }
    pub fn query_driver_off() -> String {
        decode_output(QUERY_DRIVER_OFF)
    }

    pub fn waits_for_driver(exit: u32, qc_cdfs: String, query_cdfs: String) -> MockCommandRunner {
        let m = MockCommandRunner::new();
        m.add_response(
            "query type= service",
            CmdOutput::ok(sc_query_list(&[("W32Time", "Windows-Zeitgeber", 1, exit)])),
        );
        m.add_response(
            "qc W32Time",
            CmdOutput::ok(decode_output(QC_WAITS_FOR_DRIVER)),
        );
        m.add_response("qc cdfs", CmdOutput::ok(qc_cdfs));
        m.add_response("query cdfs", CmdOutput::ok(query_cdfs));
        m
    }

    pub fn waits_for_a_switched_off_driver() -> MockCommandRunner {
        waits_for_driver(1068, qc_driver_off(), query_driver_off())
    }

    pub fn depends_on(name: &str, on: &[&str]) -> CmdOutput {
        CmdOutput::ok(decode_output(QC_HVHOST).replace("HvHost", name).replace(
            "DEPENDENCIES       : hvservice",
            &format!(
                "DEPENDENCIES       : {}",
                on.join("\r\n                           : ")
            ),
        ))
    }

    pub fn listing(services: &[(&str, &str, u32, u32)]) -> MockCommandRunner {
        let m = MockCommandRunner::new();
        m.add_response(
            "query type= service",
            CmdOutput::ok(sc_query_list(services)),
        );
        m.add_response("qc CmService", CmdOutput::ok(decode_output(QC_CMSERVICE)));
        for n in ["HvHost", "hvhost"] {
            m.add_response(format!("qc {n}"), CmdOutput::ok(decode_output(QC_HVHOST)));
        }
        m.add_response("qc vmcompute", CmdOutput::ok(decode_output(QC_VMCOMPUTE)));
        let hv = decode_output(QC_HVSERVICE);
        m.add_response("qc hvservice", CmdOutput::ok(hv.clone()));
        for n in ["wcifs", "hvsocketcontrol", "condrv"] {
            m.add_response(format!("qc {n}"), CmdOutput::ok(hv.replace("hvservice", n)));
        }
        m
    }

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
