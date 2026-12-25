use crate::utils::registry::RegValue;

#[cfg(test)]
pub(super) const NCSI_INTERNET_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet";
pub(super) const NCSI_ACTIVE_PROBING_VALUE: &str = "EnableActiveProbing";

/// Only an explicit `0` disables NCSI active probing; missing defaults to enabled (`1`).
pub fn ncsi_probing_disabled(value: Option<&RegValue>) -> bool {
    value.and_then(|v| v.number()) == Some(0)
}
