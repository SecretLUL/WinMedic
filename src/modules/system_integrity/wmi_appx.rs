//! WMI functional health probe and AppX package status inspection.

pub(super) const WMI_PROBE_SCRIPT: &str = "foreach ($class in 'Win32_OperatingSystem', 'Win32_ComputerSystem', 'Win32_Volume') { try { $null = Get-CimInstance -ClassName $class -ErrorAction Stop; \"OK $class\" } catch { \"FAIL $class $($_.Exception.Message)\" } }";
pub(super) const APPX_PACKAGES_SCRIPT: &str = "Get-AppxPackage -ErrorAction Stop | ForEach-Object { '{0}|{1}|{2}' -f $_.Status, $_.PackageFullName, $_.InstallLocation }";

pub const APPX_BROKEN: &str = "sys_appx_broken";
pub const APPX_OFFLINE: &str = "sys_appx_offline";

const OFFLINE_STATUS: [&str; 2] = ["PackageOffline", "DataOffline"];
const PASSING_STATUS: [&str; 2] = ["DeploymentInProgress", "Servicing"];

/// Returns `None` when PowerShell printed no class verdicts at all.
pub fn wmi_failures(output: &str) -> Option<Vec<String>> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("OK ") || l.starts_with("FAIL "))
        .collect();
    (!lines.is_empty()).then(|| {
        lines
            .into_iter()
            .filter_map(|l| l.strip_prefix("FAIL ").map(str::to_string))
            .collect()
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxPackage {
    pub status: String,
    pub full_name: String,
    pub install_location: String,
}

impl AppxPackage {
    pub fn name(&self) -> &str {
        self.full_name.split('_').next().unwrap_or(&self.full_name)
    }

    fn status_among(&self, names: &[&str]) -> bool {
        self.status
            .split(',')
            .any(|s| names.iter().any(|n| s.trim().eq_ignore_ascii_case(n)))
    }

    pub fn offline(&self) -> bool {
        self.status_among(&OFFLINE_STATUS)
    }

    pub fn damaged(&self) -> bool {
        !self.offline()
            && self.status.split(',').map(str::trim).any(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("Ok")
                    && !PASSING_STATUS.iter().any(|n| s.eq_ignore_ascii_case(n))
            })
    }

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

pub fn broken_packages(packages: Vec<AppxPackage>) -> Vec<AppxPackage> {
    packages
        .into_iter()
        .filter(|p| p.damaged() && !p.install_location.is_empty())
        .collect()
}

pub fn offline_packages(packages: &[AppxPackage]) -> Vec<AppxPackage> {
    packages
        .iter()
        .filter(|p| p.offline() && !p.install_location.is_empty())
        .cloned()
        .collect()
}
