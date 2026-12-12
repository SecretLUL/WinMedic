use crate::utils::registry::RegValue;

/// Where Windows configures Network Connectivity Status Indicator (NCSI)
/// active probing.
pub(super) const NCSI_INTERNET_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet";

/// DWORD value controlling whether NCSI actively probes internet connectivity.
/// Windows treats a missing value as enabled (`1`). Only an explicit `0`
/// disables active probing.
pub(super) const NCSI_ACTIVE_PROBING_VALUE: &str = "EnableActiveProbing";

/// Whether `EnableActiveProbing` is explicitly set to `0`.
///
/// Missing values default to enabled (`1`) in Windows and are NOT a finding.
pub fn ncsi_probing_disabled(value: Option<&RegValue>) -> bool {
    value.and_then(|v| v.number()) == Some(0)
}
