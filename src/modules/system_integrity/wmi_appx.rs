//! WMI functional health probe and AppX package status inspection.

/// Asks WMI for the classes WinMedic's own checks read, one line per class.
pub(super) const WMI_PROBE_SCRIPT: &str = "foreach ($class in 'Win32_OperatingSystem', 'Win32_ComputerSystem', 'Win32_Volume') { try { $null = Get-CimInstance -ClassName $class -ErrorAction Stop; \"OK $class\" } catch { \"FAIL $class $($_.Exception.Message)\" } }";

/// The failed classes in [`WMI_PROBE_SCRIPT`]'s output, or `None` when it
/// printed no verdict at all - PowerShell itself failing is not WMI failing.
pub fn wmi_failures(output: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("OK ") || l.starts_with("FAIL "))
        .collect();
    if lines.is_empty() {
        return None;
    }
    Some(
        lines
            .into_iter()
            .filter_map(|l| l.strip_prefix("FAIL ").map(str::to_string))
            .collect(),
    )
}

/// Every app package of this user as `status|full name|install location`.
pub(super) const APPX_PACKAGES_SCRIPT: &str = "Get-AppxPackage -ErrorAction Stop | ForEach-Object { '{0}|{1}|{2}' -f $_.Status, $_.PackageFullName, $_.InstallLocation }";

/// The finding for damaged app packages.
pub const APPX_BROKEN: &str = "sys_appx_broken";

/// The finding for app packages on a drive that is not there.
pub const APPX_OFFLINE: &str = "sys_appx_offline";

/// The package or its data is on a drive that is not there.
const OFFLINE_STATUS: [&str; 2] = ["PackageOffline", "DataOffline"];

/// A Store install or update is working on the package; it passes on its own.
const PASSING_STATUS: [&str; 2] = ["DeploymentInProgress", "Servicing"];

/// One line of [`APPX_PACKAGES_SCRIPT`]'s output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxPackage {
    pub status: String,
    pub full_name: String,
    pub install_location: String,
}

impl AppxPackage {
    /// `Microsoft.WindowsStore` out of its full name.
    pub fn name(&self) -> &str {
        self.full_name.split('_').next().unwrap_or(&self.full_name)
    }

    /// Whether one of the names in its `Status` is among `names`.
    fn status_among(&self, names: &[&str]) -> bool {
        self.status.split(',').any(|status| {
            names
                .iter()
                .any(|name| status.trim().eq_ignore_ascii_case(name))
        })
    }

    /// Whether it or its data is on a drive that is not there.
    pub fn offline(&self) -> bool {
        self.status_among(&OFFLINE_STATUS)
    }

    /// Whether Windows reports it damaged: `Modified`, `Tampered`,
    /// `NeedsRemediation`, `DependencyIssue`, `LicenseIssue` or any other
    /// non-empty status except `Ok`, unless it is offline or being serviced.
    pub fn damaged(&self) -> bool {
        !self.offline()
            && self.status.split(',').map(str::trim).any(|status| {
                !status.is_empty()
                    && !status.eq_ignore_ascii_case("Ok")
                    && !PASSING_STATUS
                        .iter()
                        .any(|name| status.eq_ignore_ascii_case(name))
            })
    }

    /// The drive that is not there, `E:`: the one its folder is on, when it
    /// is `PackageOffline` and the folder starts with a drive letter.
    pub(super) fn missing_drive(&self) -> Option<&str> {
        if !self.status_among(&["PackageOffline"]) {
            return None;
        }
        let drive = self.install_location.get(..2)?;
        (drive.ends_with(':') && drive.starts_with(|c: char| c.is_ascii_alphabetic()))
            .then_some(drive)
    }
}

pub fn parse_appx_packages(output: &str) -> Vec<AppxPackage> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(3, '|');
            Some(AppxPackage {
                status: fields.next()?.to_string(),
                full_name: fields.next()?.to_string(),
                install_location: fields.next()?.to_string(),
            })
        })
        .collect()
}

/// The damaged packages that have a folder.
pub fn broken_packages(packages: Vec<AppxPackage>) -> Vec<AppxPackage> {
    packages
        .into_iter()
        .filter(|p| p.damaged() && !p.install_location.is_empty())
        .collect()
}

/// The packages on a drive that is not there, with the folder they are in.
pub fn offline_packages(packages: &[AppxPackage]) -> Vec<AppxPackage> {
    packages
        .iter()
        .filter(|p| p.offline() && !p.install_location.is_empty())
        .cloned()
        .collect()
}
