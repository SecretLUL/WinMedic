use crate::modules::service_chain::Chain;
use crate::utils::cmd::ps_single_quoted;
use crate::utils::pnp::{PnpDevice, slug};

/// `CM_PROB_DISABLED`: the device is disabled in Device Manager.
pub(super) const DEVICE_DISABLED: u32 = 22;
/// `CM_PROB_NEED_RESTART`: the device starts after Windows restarts.
pub(super) const NEEDS_RESTART: u32 = 14;

/// Where a device's settings are, `ConfigFlags` among them.
pub(super) const ENUM_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Enum";

/// A Windows system device, and what goes wrong while it is disabled.
///
/// The Devices & Drivers check leaves every disabled device alone, which is
/// right for hardware someone switched off. These are parts of Windows
/// itself that tuning tools switch off.
pub(super) struct CoreDevice {
    /// The device's hardware ID. Its instance ID starts with it:
    /// `ROOT\HVSERVICE\0000` for `ROOT\HVSERVICE`.
    pub(super) hardware_id: &'static str,
    pub(super) display: &'static str,
    /// What stops working while it is disabled. Only what has been observed
    /// or is documented; without that, a neutral sentence.
    pub(super) breaks: &'static str,
    /// Disabling it is known to break something, so the finding is a ticked
    /// warning. Otherwise it is an unticked hint.
    pub(super) known_fault: bool,
}

/// No fault is known to come from disabling the device.
pub(super) const NO_KNOWN_FAULT: &str = "No fault is known to come from this; enable it if something has misbehaved since it was disabled.";

pub(super) const CORE_DEVICES: &[CoreDevice] = &[
    // On the development PC a tuning tool had disabled it. HvHost then
    // stopped at every start with an error (31; 298 while the services were
    // grouped), CmService could not start, and installing Windows Sandbox
    // was rolled back twice (CBS_E_INSTALLERS_FAILED). Enabled again on
    // 2026-10-08, HvHost started at once and Windows Sandbox installed.
    CoreDevice {
        hardware_id: r"ROOT\HVSERVICE",
        display: "Microsoft Hypervisor Service",
        breaks: "Without it the HV Host Service stops with an error: Windows Sandbox and containers do not start, and installing Windows Sandbox is rolled back.",
        known_fault: true,
    },
    // Disabled by the same tuning tool; nothing was seen to break.
    CoreDevice {
        hardware_id: r"ROOT\NDISVIRTUALBUS",
        display: "NDIS Virtual Network Adapter Enumerator",
        breaks: NO_KNOWN_FAULT,
        known_fault: false,
    },
    // Disabled by the same tuning tool; nothing was seen to break.
    CoreDevice {
        hardware_id: r"ACPI\PNP0103",
        display: "High Precision Event Timer",
        breaks: NO_KNOWN_FAULT,
        known_fault: false,
    },
];

/// The entry for the device with `instance_id`: the one whose hardware ID it
/// starts with, followed by a backslash, in any case. SetupAPI reports
/// `ROOT\HVSERVICE\0000`, pnputil the same device as `ROOT\hvservice\0000`.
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
/// The advice about a driver that is switched off and keeps a service from
/// starting (#141).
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

/// What a finding calls the service a chain starts with: the name the user
/// knows, else the one `sc` uses.
pub(super) fn head_name(chain: &Chain) -> &str {
    let head = chain.head();
    if head.display_name.is_empty() {
        &head.name
    } else {
        &head.display_name
    }
}

/// What a finding calls `device`: its entry's name, else its own.
pub(crate) fn device_name(device: &PnpDevice) -> String {
    match core_device(&device.instance_id) {
        Some(entry) => entry.display.to_string(),
        None if device.name.trim().is_empty() => device.instance_id.clone(),
        None => device.name.trim().to_string(),
    }
}

/// The chains for technical details, one a line.
pub(super) fn chain_details(chains: &[&Chain]) -> String {
    chains
        .iter()
        .map(|chain| chain.details())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Device Manager's "Enable device" for one device, through PowerShell's
/// `Enable-PnpDevice`, which clears the device's disabled flag
/// (`ConfigFlags`) and starts it.
///
/// Not `pnputil /enable-device`: pnputil refuses a device that was already
/// disabled when Windows started. It reads the device's state from its
/// `DEVPKEY_Device_DevNodeStatus` property, which Windows does not report
/// for such a device, lists it as disconnected and fails with
/// `ERROR_DEVICE_NOT_CONNECTED` (1167). `Enable-PnpDevice` enabled the same
/// device without a restart - in Windows Sandbox, and on 2026-10-08 the
/// development PC's Microsoft Hypervisor Service.
pub(super) fn enable_device_script(instance_id: &str) -> String {
    format!(
        "Enable-PnpDevice -InstanceId {} -Confirm:$false -ErrorAction Stop",
        ps_single_quoted(instance_id)
    )
}

/// Holds `SvcHostSplitThresholdInKB`.
pub(super) const CONTROL_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
pub(super) const SPLIT_THRESHOLD: &str = "SvcHostSplitThresholdInKB";
pub const SPLIT_THRESHOLD_ID: &str = "tweak_svchost_split_threshold";
/// 3.5 GB in KB, the value the repair writes. On PCs with more memory than
/// 3.5 GB Windows runs most services in a process of their own, and groups
/// them on PCs with less (Microsoft Learn, "Service host grouping in
/// Windows 10").
pub(super) const DEFAULT_SPLIT_THRESHOLD_KB: u64 = 3_670_016;

/// Whether `threshold_kb` keeps Windows from splitting its services on a PC
/// whose memory Windows reports as `ram_bytes`: it gives each service a
/// process of its own only while it has more memory than that.
///
/// Measured against the memory Windows has (`GlobalMemoryStatusEx`), not
/// against what is installed. On the development PC the tuning tool had
/// set exactly the installed 32 GB, 33554432 KB, above the 33119136 KB
/// Windows has, and the services ran grouped.
///
/// Only where Windows' own value would split them. On a PC with less memory
/// than [`DEFAULT_SPLIT_THRESHOLD_KB`] - 2 or 3 GB, or 4 GB with part of it
/// reserved for graphics - the default groups the services too, by design:
/// there it was a finding on an untouched Windows, and the repair wrote the
/// same value back, so the next scan raised it again.
pub fn keeps_services_grouped(threshold_kb: u64, ram_bytes: u64) -> bool {
    let ram_kb = ram_bytes / 1024;
    threshold_kb > ram_kb && ram_kb >= DEFAULT_SPLIT_THRESHOLD_KB
}
