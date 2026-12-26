use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::service_chain::{self, Chain, DriverOff};
use crate::modules::{ModuleConfig, ModuleProgress, Unchecked, send_progress};
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use crate::utils::pnp::{PnpDevice, Remedy, meaning, remedy, slug};
use crate::utils::registry::{BackupSpec, RegData, RegView, SafeRegistry};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub(super) const SYSTEM_DEVICES_NOT_CHECKED: &str =
    "Windows' system devices were not checked: Windows did not list the devices.";
pub(super) const SERVICE_CHAINS_NOT_CHECKED: &str = "Services that stopped with an error were not followed to their devices: Windows did not list the services.";
pub(super) const SERVICE_GROUPING_NOT_CHECKED: &str =
    "How Windows groups its services was not checked: the setting could not be read.";

pub(super) const DEVICE_DISABLED: u32 = 22;
pub(super) const NEEDS_RESTART: u32 = 14;
pub(super) const ENUM_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum";

pub(super) struct CoreDevice {
    pub(super) hardware_id: &'static str,
    pub(super) display: &'static str,
    pub(super) breaks: &'static str,
    pub(super) known_fault: bool,
}

pub(super) const NO_KNOWN_FAULT: &str = "No fault is known to come from this; enable it if something has misbehaved since it was disabled.";

pub(super) const CORE_DEVICES: &[CoreDevice] = &[
    CoreDevice {
        hardware_id: r"ROOT\HVSERVICE",
        display: "Microsoft Hypervisor Service",
        breaks: "Without it the HV Host Service stops with an error: Windows Sandbox and containers do not start, and installing Windows Sandbox is rolled back.",
        known_fault: true,
    },
    CoreDevice {
        hardware_id: r"ROOT\NDISVIRTUALBUS",
        display: "NDIS Virtual Network Adapter Enumerator",
        breaks: NO_KNOWN_FAULT,
        known_fault: false,
    },
    CoreDevice {
        hardware_id: r"ACPI\PNP0103",
        display: "High Precision Event Timer",
        breaks: NO_KNOWN_FAULT,
        known_fault: false,
    },
];

pub(super) fn core_device(instance_id: &str) -> Option<&'static CoreDevice> {
    CORE_DEVICES.iter().find(|entry| {
        let len = entry.hardware_id.len();
        instance_id
            .get(..len)
            .is_some_and(|start| start.eq_ignore_ascii_case(entry.hardware_id))
            && instance_id[len..].starts_with('\\')
            && instance_id.len() > len + 1
    })
}

pub(super) const DEVICE_ID_PREFIX: &str = "tweak_dev_";
pub(super) const CHAIN_ID_PREFIX: &str = "tweak_chain_";
pub(super) const DRIVER_OFF_ID_PREFIX: &str = "tweak_driver_off_";

pub(super) fn driver_off_issue_id(driver: &str) -> String {
    format!("{DRIVER_OFF_ID_PREFIX}{}", slug(driver))
}

pub(super) fn device_issue_id(instance_id: &str) -> String {
    format!("{DEVICE_ID_PREFIX}{}", slug(instance_id))
}

pub(super) fn chain_issue_id(instance_id: &str) -> String {
    format!("{CHAIN_ID_PREFIX}{}", slug(instance_id))
}

pub(super) fn head_name(chain: &Chain) -> &str {
    let head = chain.head();
    if head.display_name.is_empty() {
        &head.name
    } else {
        &head.display_name
    }
}

pub(crate) fn device_name(device: &PnpDevice) -> String {
    match core_device(&device.instance_id) {
        Some(entry) => entry.display.to_string(),
        None if device.name.trim().is_empty() => device.instance_id.clone(),
        None => device.name.trim().to_string(),
    }
}

pub(super) fn chain_details(chains: &[&Chain]) -> String {
    chains
        .iter()
        .map(|chain| chain.details())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Uses `Enable-PnpDevice` because `pnputil` fails with error 1167 on boot-disabled devices.
pub(super) fn enable_device_script(instance_id: &str) -> String {
    format!(
        "Enable-PnpDevice -InstanceId {} -Confirm:$false -ErrorAction Stop",
        ps_single_quoted(instance_id)
    )
}

pub(super) const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
pub(super) const SPLIT_THRESHOLD: &str = "SvcHostSplitThresholdInKB";
pub const SPLIT_THRESHOLD_ID: &str = "tweak_svchost_split_threshold";
/// 3.5 GB in KB: Windows splits services above this RAM threshold.
pub(super) const DEFAULT_SPLIT_THRESHOLD_KB: u64 = 3_670_016;

/// Measured against OS-usable RAM (`GlobalMemoryStatusEx`), and only when RAM >= 3.5 GB.
pub fn keeps_services_grouped(threshold_kb: u64, ram_bytes: u64) -> bool {
    let ram_kb = ram_bytes / 1024;
    threshold_kb > ram_kb && ram_kb >= DEFAULT_SPLIT_THRESHOLD_KB
}

fn enable_steps(device: &PnpDevice, cfg: &ModuleConfig) -> Vec<String> {
    let mut steps = Vec::new();
    if cfg.auto_backup_registry {
        steps.push(format!(
            "Back up ConfigFlags of {ENUM_KEY}\\{} to the registry backups",
            device.instance_id
        ));
    }
    steps.extend([
        format!(
            "Run {} (Device Manager: Enable device)",
            enable_device_script(&device.instance_id)
        ),
        "Check that the device no longer reports a problem".into(),
    ]);
    steps
}

pub(super) fn device_issue(
    device: &PnpDevice,
    chains: &[&Chain],
    cfg: &ModuleConfig,
) -> Option<Issue> {
    if device.problem != DEVICE_DISABLED {
        return None;
    }
    let entry = core_device(&device.instance_id)?;
    let breaks_here = !chains.is_empty();
    let desc = if breaks_here {
        let s: Vec<_> = chains.iter().map(|c| c.sentence(entry.display)).collect();
        format!(
            "{} This Windows device is disabled in Device Manager, which tuning tools do. {}",
            s.join(" "),
            if entry.known_fault { entry.breaks } else { "" }
        )
        .trim_end()
        .to_string()
    } else {
        format!(
            "This Windows device is disabled in Device Manager, which tuning tools do. {}",
            entry.breaks
        )
    };
    let details = format!(
        "Device: {}\nInstance ID: {}\nProblem code: {} (disabled){}",
        device.name,
        device.instance_id,
        device.problem,
        if breaks_here {
            format!("\n{}", chain_details(chains))
        } else {
            String::new()
        }
    );
    let mut i = super::tweak_issue(
        device_issue_id(&device.instance_id),
        format!("'{}' is disabled", entry.display),
        if entry.known_fault || breaks_here {
            Severity::Warning
        } else {
            Severity::Info
        },
        RiskScore::Medium,
        desc,
        details,
        format!("Enable '{}' again", entry.display),
        enable_steps(device, cfg),
    )
    .with_benefit(RepairBenefit::Devices);
    i.is_selected = entry.known_fault || breaks_here;
    Some(i)
}

fn chain_issue(device: &PnpDevice, chains: &[&Chain], cfg: &ModuleConfig) -> Issue {
    let name = device_name(device);
    let sentences: Vec<_> = chains.iter().map(|c| c.sentence(&name)).collect();
    let (id, title) = (
        chain_issue_id(&device.instance_id),
        format!("'{}' cannot start", head_name(chains[0])),
    );
    if device.problem == DEVICE_DISABLED {
        let mut i = super::tweak_issue(
            id,
            title,
            Severity::Warning,
            RiskScore::Medium,
            format!("{} Enabling the device lets the service start. Leave unticked if disabled on purpose.", sentences.join(" ")),
            format!("Device: {}\nInstance ID: {}\nProblem code: {} (disabled)\n{}", device.name, device.instance_id, device.problem, chain_details(chains)),
            format!("Enable '{name}' again"),
            enable_steps(device, cfg),
        )
        .with_benefit(RepairBenefit::Devices);
        i.is_selected = false;
        return i;
    }
    let (rec, step) = match remedy(device.problem) {
        Remedy::None => (
            format!("Fix '{name}' first: it {}", meaning(device.problem)),
            format!(
                "Device Manager -> '{name}' ({}) -> Properties -> Device status",
                device.instance_id
            ),
        ),
        _ => (
            format!("Repair '{name}' under Devices & Drivers"),
            format!("Run the repair of '{name}' under Devices & Drivers, then restart Windows"),
        ),
    };
    super::tweak_issue(
        id,
        title,
        Severity::Warning,
        RiskScore::Low,
        sentences.join(" "),
        chain_details(chains),
        rec,
        vec![step],
    )
    .with_advice_only()
}

fn driver_off_findings(drivers_off: &[DriverOff]) -> Vec<Issue> {
    let mut seen: Vec<&str> = Vec::new();
    for c in drivers_off {
        if !seen.iter().any(|k| k.eq_ignore_ascii_case(&c.driver)) {
            seen.push(&c.driver);
        }
    }
    seen.into_iter()
        .map(|drv| {
            let cs: Vec<_> = drivers_off.iter().filter(|c| c.driver.eq_ignore_ascii_case(drv)).collect();
            let (label, head) = (cs[0].driver_label(), cs[0].head());
            let hn = if head.display_name.is_empty() { &head.name } else { &head.display_name };
            super::tweak_issue(
                driver_off_issue_id(drv),
                format!("'{hn}' cannot start"),
                Severity::Warning,
                RiskScore::Low,
                format!("{} WinMedic does not know which start type this driver had.", cs.iter().map(|c| c.sentence()).collect::<Vec<_>>().join(" ")),
                format!("Driver: {label}\nSTART_TYPE: 4 (switched off)\n{}", cs.iter().map(|c| c.details()).collect::<Vec<_>>().join("\n")),
                format!("Restore start type of driver '{label}', then start the service again"),
                vec![
                    format!("sc config {drv} start= demand (use the driver's original start type if known)"),
                    format!("Start '{hn}' again, or restart Windows"),
                ],
            )
            .with_advice_only()
        })
        .collect()
}

pub(super) async fn scan(
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
    ram_bytes: u64,
    not_checked: &Unchecked,
    tx: &Option<Sender<ModuleProgress>>,
) -> Vec<Issue> {
    send_progress(
        tx,
        super::MODULE_ID,
        40,
        "Checking Windows system devices...",
        None,
    )
    .await;
    let mut issues = Vec::new();
    match runner.connected_devices().await {
        Ok(devices) => {
            let failing = service_chain::failing(runner, &devices)
                .await
                .unwrap_or_else(|_| {
                    not_checked.push(SERVICE_CHAINS_NOT_CHECKED);
                    service_chain::Failing::default()
                });
            for d in &devices {
                let cs: Vec<&Chain> = failing
                    .chains
                    .iter()
                    .filter(|c| c.device.instance_id == d.instance_id)
                    .collect();
                if let Some(i) = device_issue(d, &cs, cfg) {
                    issues.push(i);
                } else if !cs.is_empty() {
                    issues.push(chain_issue(d, &cs, cfg));
                }
            }
            issues.extend(driver_off_findings(&failing.drivers_off));
        }
        Err(_) => not_checked.push(SYSTEM_DEVICES_NOT_CHECKED),
    }
    match safe
        .read_dword(CONTROL_KEY, SPLIT_THRESHOLD, RegView::Default)
        .await
    {
        Ok(Some(kb)) if keeps_services_grouped(u64::from(kb), ram_bytes) => {
            let gb = |k: u64| k as f64 / (1024.0 * 1024.0);
            let mut steps = Vec::new();
            if cfg.auto_backup_registry {
                steps.push(format!(
                    "Back up {SPLIT_THRESHOLD} ({CONTROL_KEY}) to the registry backups"
                ));
            }
            steps.extend([
                format!("reg add {CONTROL_KEY} /v {SPLIT_THRESHOLD} /t REG_DWORD /d {DEFAULT_SPLIT_THRESHOLD_KB} /f"),
                "Read the value back".into(),
                "Restart Windows".into(),
            ]);
            let mut i = super::tweak_issue(
                SPLIT_THRESHOLD_ID,
                "Windows services share their processes",
                Severity::Warning,
                RiskScore::High,
                format!("{SPLIT_THRESHOLD} is {:.1} GB (above {:.1} GB usable RAM), forcing services into shared processes.", gb(u64::from(kb)), gb(ram_bytes / 1024)),
                format!("{CONTROL_KEY}\\{SPLIT_THRESHOLD} = {kb} KB\nMemory Windows has: {} KB", ram_bytes / 1024),
                "Set it back to 3.5 GB, Windows' default, and restart Windows",
                steps,
            )
            .with_requires_reboot(true)
            .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
            .with_benefit(RepairBenefit::Memory);
            i.is_selected = false;
            issues.push(i);
        }
        Ok(_) => {}
        Err(_) => not_checked.push(SERVICE_GROUPING_NOT_CHECKED),
    }
    issues
}

pub(super) async fn fix_device(
    issue_id: &str,
    runner: &dyn CommandRunner,
    safe: &SafeRegistry,
    cfg: &ModuleConfig,
) -> Result<String, String> {
    let devices = runner.connected_devices().await?;
    let for_chain = issue_id.starts_with(CHAIN_ID_PREFIX);
    let Some(device) = devices.iter().find(|d| {
        if for_chain {
            chain_issue_id(&d.instance_id) == issue_id
        } else {
            core_device(&d.instance_id).is_some() && device_issue_id(&d.instance_id) == issue_id
        }
    }) else {
        return Ok("The device is no longer connected - nothing to change.".into());
    };
    let name = device_name(device);
    if device.problem != DEVICE_DISABLED {
        return Ok(format!(
            "'{name}' is no longer disabled - nothing to change."
        ));
    }
    let waiting = if for_chain {
        let chains = service_chain::failing_chains(runner, &devices)
            .await
            .map_err(|e| {
                format!("Aborted: could not check services waiting for '{name}' ({e}).")
            })?;
        let Some(c) = chains
            .iter()
            .find(|c| c.device.instance_id == device.instance_id)
        else {
            return Ok(format!(
                "No service waits for '{name}' any more - nothing to change."
            ));
        };
        format!(" If '{}' is still stopped, restart Windows.", head_name(c))
    } else {
        String::new()
    };
    let key = format!("{ENUM_KEY}\\{}", device.instance_id);
    let backups = [BackupSpec::value(
        &key,
        "ConfigFlags",
        RegView::Default,
        format!("Before enabling '{name}'"),
    )];
    let (_, out) = safe
        .run_with_backups(&backups, || async {
            Ok(runner
                .run_powershell(
                    &enable_device_script(&device.instance_id),
                    Duration::from_secs(60),
                )
                .await)
        })
        .await
        .map_err(|e| e.to_string())?;
    let refusal = match &out {
        Ok(o) if !o.success => format!(" Enable-PnpDevice: {}", o.error_detail()),
        Err(e) => format!(" Enable-PnpDevice: {e}"),
        Ok(_) => String::new(),
    };
    match runner
        .connected_devices()
        .await?
        .into_iter()
        .find(|d| d.instance_id.eq_ignore_ascii_case(&device.instance_id))
        .map(|d| d.problem)
    {
        Some(0) => Ok(format!(
            "'{name}' is enabled again and works.{waiting}{}",
            super::backup_note(
                cfg.auto_backup_registry,
                " Its old setting is in the registry backups."
            )
        )),
        Some(DEVICE_DISABLED) => Err(format!(
            "Windows did not enable '{name}'; it is still disabled.{refusal}"
        )),
        Some(NEEDS_RESTART) => Err(format!(
            "'{name}' is enabled, but Windows starts it only after a restart."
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

pub(super) async fn fix_split_threshold(
    safe: &SafeRegistry,
    ram_bytes: u64,
) -> Result<String, String> {
    let kb = safe
        .read_dword(CONTROL_KEY, SPLIT_THRESHOLD, RegView::Default)
        .await
        .map_err(|e| e.to_string())?;
    if !matches!(kb, Some(v) if keeps_services_grouped(u64::from(v), ram_bytes)) {
        return Ok(format!(
            "{SPLIT_THRESHOLD} no longer keeps services together - nothing to change."
        ));
    }
    safe.set_value_verified(
        CONTROL_KEY,
        SPLIT_THRESHOLD,
        &RegData::Dword(DEFAULT_SPLIT_THRESHOLD_KB as u32),
        RegView::Default,
        Some(BackupSpec::value(
            CONTROL_KEY,
            SPLIT_THRESHOLD,
            RegView::Default,
            format!("Before setting {SPLIT_THRESHOLD} back to 3.5 GB"),
        )),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "{SPLIT_THRESHOLD} is back at 3.5 GB. Restart Windows."
    ))
}
