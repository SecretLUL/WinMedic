//! The devices Windows knows, asked of its device manager directly.
//!
//! WMI's `Win32_PnPEntity` has the same problem codes, but reaching it takes a
//! PowerShell start and a WMI provider. On a busy CI runner that did not
//! answer within twice 30 seconds, and a PC whose WMI is broken - which
//! WinMedic diagnoses - would not answer at all. SetupAPI and CfgMgr32 answer
//! in milliseconds, without either.

/// `CM_PROB_FAILED_INSTALL`: Windows found the device but has no driver for it.
pub const NO_DRIVER: u32 = 28;

/// What WinMedic can do about a Device Manager problem code (`CM_PROB_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remedy {
    /// Not a fault: switched off on purpose, unplugged, or on its way out.
    None,
    /// Look for hardware changes, which installs a driver Windows has by now.
    FindDriver,
    /// Restart the device.
    Restart,
    /// Restarting the device cannot help; report advice instead.
    Advice,
}

/// Classify a Device Manager problem code (`CM_PROB_*`) into the action WinMedic can take.
pub fn remedy(problem: u32) -> Remedy {
    match problem {
        // 0 no problem, 21 being removed, 22 disabled, 29 disabled by the
        // firmware, 45 not connected, 46 Windows shutting down, 47 prepared
        // for safe removal, 53 reserved for the kernel debugger.
        0 | 21 | 22 | 29 | 45 | 46 | 47 | 53 => Remedy::None,
        NO_DRIVER => Remedy::FindDriver,
        14 | 32 | 38 | 48 | 52 => Remedy::Advice,
        _ => Remedy::Restart,
    }
}

/// What a Device Manager problem code means, after the Device Manager error code list.
pub fn meaning(problem: u32) -> &'static str {
    match problem {
        3 => "its driver may be damaged, or Windows is low on memory",
        10 => "it cannot start",
        14 => "it needs Windows to restart",
        18 => "its driver needs to be reinstalled",
        19 => "its settings in the registry are damaged",
        24 => "it is not working properly or lacks a driver",
        NO_DRIVER => "no driver is installed for it",
        31 => "Windows cannot load its driver",
        32 => "its driver's service is switched off",
        37 => "its driver failed to start",
        38 => "an old copy of its driver is still in memory",
        39 => "its driver is damaged or missing",
        43 => "it reported a problem and was stopped",
        44 => "a program or service shut it down",
        48 => "its driver is blocked because it is known to cause problems",
        52 => "its driver is not signed",
        _ => "it is not working",
    }
}

/// A device instance ID normalized for use inside a finding ID: lowercase,
/// with every character other than an ASCII letter or digit turned into `_`.
pub fn slug(instance_id: &str) -> String {
    instance_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// A device that is connected now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDevice {
    /// The problem code Device Manager shows (`CM_PROB_*`), 0 when it works.
    pub problem: u32,
    /// The setup class; empty for a device without a driver, whose driver
    /// would bring it.
    pub class: String,
    pub instance_id: String,
    /// The friendly name, else the description; empty for some devices
    /// without a driver.
    pub name: String,
    /// The service of its driver (`SPDRP_SERVICE`), the name `sc` knows it
    /// by; empty for a device without one.
    pub service: String,
    /// Its driver's key under `HKLM\SYSTEM\CurrentControlSet\Control\Class`
    /// (`SPDRP_DRIVER`): the setup class GUID and a number, such as
    /// `{4d36e968-e325-11ce-bfc1-08002be10318}\0001` for a graphics card.
    /// Empty for a device without a driver.
    pub driver: String,
}

/// Every device that is connected now, with its problem code.
#[cfg(windows)]
pub fn connected_devices() -> Result<Vec<PnpDevice>, String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_Status, CR_SUCCESS, DIGCF_ALLCLASSES, DIGCF_PRESENT, DN_HAS_PROBLEM,
        HDEVINFO, SP_DEVINFO_DATA, SPDRP_CLASS, SPDRP_DEVICEDESC, SPDRP_DRIVER, SPDRP_FRIENDLYNAME,
        SPDRP_SERVICE, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        SetupDiGetDeviceInstanceIdW,
    };

    /// RAII guard for a SetupAPI `HDEVINFO` handle so it is destroyed even on
    /// early return or unwind.
    struct DeviceInfoSet(HDEVINFO);
    impl Drop for DeviceInfoSet {
        fn drop(&mut self) {
            unsafe {
                SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }

    // SAFETY: every pointer handed to SetupAPI and CfgMgr32 points at a live
    // local of the size the call is told; `DeviceInfoSet` destroys the handle
    // exactly once on drop.
    unsafe {
        let raw = SetupDiGetClassDevsW(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_ALLCLASSES | DIGCF_PRESENT,
        );
        if raw == -1 {
            return Err(format!(
                "Windows did not list its devices: {}",
                std::io::Error::last_os_error()
            ));
        }
        let set = DeviceInfoSet(raw);

        let mut devices = Vec::new();
        for index in 0.. {
            let mut info: SP_DEVINFO_DATA = std::mem::zeroed();
            info.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
            if SetupDiEnumDeviceInfo(set.0, index, &mut info) == 0 {
                break;
            }

            // Device instance IDs are at most 200 characters.
            let mut id = [0u16; 256];
            if SetupDiGetDeviceInstanceIdW(
                set.0,
                &info,
                id.as_mut_ptr(),
                id.len() as u32,
                std::ptr::null_mut(),
            ) == 0
            {
                continue;
            }

            let (mut status, mut problem) = (0u32, 0u32);
            let has_problem = CM_Get_DevNode_Status(&mut status, &mut problem, info.DevInst, 0)
                == CR_SUCCESS
                && status & DN_HAS_PROBLEM != 0;

            let text = |property| registry_text(set.0, &info, property);
            devices.push(PnpDevice {
                problem: if has_problem { problem } else { 0 },
                class: text(SPDRP_CLASS).unwrap_or_default(),
                instance_id: utf16_until_nul(&id),
                name: text(SPDRP_FRIENDLYNAME)
                    .or_else(|| text(SPDRP_DEVICEDESC))
                    .unwrap_or_default(),
                service: text(SPDRP_SERVICE).unwrap_or_default(),
                driver: text(SPDRP_DRIVER).unwrap_or_default(),
            });
        }

        Ok(devices)
    }
}

#[cfg(not(windows))]
pub fn connected_devices() -> Result<Vec<PnpDevice>, String> {
    Ok(Vec::new())
}

/// A text property of a device, `None` when it has none.
///
/// # Safety
///
/// `set` must be a live device information set and `info` one of its members.
#[cfg(windows)]
unsafe fn registry_text(
    set: windows_sys::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    info: &windows_sys::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    property: u32,
) -> Option<String> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::SetupDiGetDeviceRegistryPropertyW;

    let mut buffer = [0u16; 512];
    // SAFETY: the buffer is as large as the size passed, in bytes.
    let found = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            set,
            info,
            property,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            std::ptr::null_mut(),
        )
    };
    let text = utf16_until_nul(&buffer);
    (found != 0 && !text.is_empty()).then_some(text)
}

fn utf16_until_nul(units: &[u16]) -> String {
    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_ends_at_the_first_nul() {
        let units: Vec<u16> = "Brio 500\0junk".encode_utf16().collect();
        assert_eq!(utf16_until_nul(&units), "Brio 500");
        assert_eq!(utf16_until_nul(&[]), "");
    }

    #[test]
    fn remedy_meaning_and_slug_classify_problem_codes() {
        assert_eq!(remedy(0), Remedy::None);
        assert_eq!(remedy(22), Remedy::None);
        assert_eq!(remedy(NO_DRIVER), Remedy::FindDriver);
        assert_eq!(remedy(32), Remedy::Advice);
        assert_eq!(remedy(43), Remedy::Restart);
        assert_eq!(meaning(NO_DRIVER), "no driver is installed for it");
        assert_eq!(slug(r"USB\VID_046D&PID_085E\1"), "usb_vid_046d_pid_085e_1");
    }

    /// Reads, changes nothing: every Windows has devices, each has an
    /// instance ID, drivers are services, and a driver has its key under
    /// `Control\Class`.
    #[cfg(windows)]
    #[test]
    fn windows_lists_its_devices() {
        let devices = connected_devices().unwrap();
        assert!(!devices.is_empty());
        assert!(devices.iter().all(|d| !d.instance_id.is_empty()));
        assert!(devices.iter().any(|d| !d.service.is_empty()));
        assert!(
            devices.iter().any(|d| is_driver_key(&d.driver)),
            "{devices:?}"
        );
    }

    /// `{4d36e968-e325-11ce-bfc1-08002be10318}\0001`: a class GUID in
    /// braces, a backslash and four digits.
    #[cfg(windows)]
    fn is_driver_key(key: &str) -> bool {
        key.split_once('\\').is_some_and(|(class, number)| {
            class.len() == 38
                && class.starts_with('{')
                && class.ends_with('}')
                && number.len() == 4
                && number.bytes().all(|b| b.is_ascii_digit())
        })
    }
}
