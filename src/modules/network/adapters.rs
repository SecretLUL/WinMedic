use crate::utils::cmd::{parse_ps_json, ps_single_quoted};
use serde::Deserialize;

/// Single query for both address and disabled checks to occupy only one PowerShell slot.
pub(super) const ADAPTERS_SCRIPT: &str = "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $ip = Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; $addr = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.IPAddress } | Where-Object { $_ }); [PSCustomObject]@{ guid = [string]$_.InterfaceGuid; status = [string]$_.Status; admin_status = [string]$_.AdminStatus; dhcp = [bool]($ip -and [string]$ip.Dhcp -eq 'Enabled'); addresses = $addr; name = [string]$_.Name } }";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterIpv4 {
    pub name: String,
    pub dhcp: bool,
    pub addresses: Vec<String>,
}

impl AdapterIpv4 {
    /// Manual 169.254.x.x addresses are left alone (often intentional direct cables).
    pub fn dhcp_failed(&self) -> bool {
        self.dhcp && !self.addresses.is_empty() && self.addresses.iter().all(|a| is_apipa(a))
    }
    #[cfg(test)]
    pub(super) fn has_usable_address(&self) -> bool {
        self.addresses.iter().any(|a| !is_apipa(a))
    }
}

fn is_apipa(address: &str) -> bool {
    address.starts_with("169.254.")
}

pub fn parse_adapters(output: &str) -> Vec<AdapterIpv4> {
    parse_physical_adapters(output)
        .iter()
        .filter(|a| a.is_up())
        .map(|a| AdapterIpv4 {
            name: a.name.clone(),
            dhcp: a.dhcp,
            addresses: a.addresses.clone(),
        })
        .collect()
}

/// Keyed on `InterfaceGuid` so similar/non-ASCII display names never collide.
pub(super) fn guid_slug(guid: &str) -> String {
    slug(guid.trim_matches(['{', '}']))
}

pub(super) fn slug(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub(super) fn no_dhcp_issue_id(a: &PhysicalAdapter) -> String {
    format!("net_no_dhcp_{}", guid_slug(&a.guid))
}
pub(super) fn adapter_off_issue_id(a: &PhysicalAdapter) -> String {
    format!("net_adapter_disabled_{}", guid_slug(&a.guid))
}
pub(super) fn dead_dns_issue_id(a: &PhysicalAdapter) -> String {
    format!("net_static_dns_dead_{}", guid_slug(&a.guid))
}

/// Prefers GUID match, falling back to legacy name-slug matches (faulty adapters first).
pub(super) fn find_adapter_for_issue<F: Fn(&PhysicalAdapter) -> bool>(
    adapters: Vec<PhysicalAdapter>,
    issue_id: &str,
    prefix: &str,
    is_faulty: F,
) -> Option<PhysicalAdapter> {
    let token = issue_id.strip_prefix(prefix)?;
    let idx = adapters
        .iter()
        .position(|a| guid_slug(&a.guid) == token)
        .or_else(|| {
            adapters
                .iter()
                .position(|a| is_faulty(a) && slug(&a.name) == token)
        })
        .or_else(|| adapters.iter().position(|a| slug(&a.name) == token))?;
    Some(adapters.into_iter().nth(idx).unwrap())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PhysicalAdapter {
    pub guid: String,
    pub status: String,
    pub admin_status: String,
    pub dhcp: bool,
    pub addresses: Vec<String>,
    pub name: String,
}

impl PhysicalAdapter {
    pub(super) fn is_up(&self) -> bool {
        self.status.eq_ignore_ascii_case("Up")
    }
    pub fn switched_off(&self) -> bool {
        self.admin_status.eq_ignore_ascii_case("Down")
    }
    pub(super) fn dhcp_failed(&self) -> bool {
        self.is_up()
            && self.dhcp
            && !self.addresses.is_empty()
            && self.addresses.iter().all(|a| is_apipa(a))
    }
    pub(super) fn has_usable_address(&self) -> bool {
        self.is_up() && self.addresses.iter().any(|a| !is_apipa(a))
    }
}

pub fn parse_physical_adapters(output: &str) -> Vec<PhysicalAdapter> {
    parse_ps_json::<Vec<PhysicalAdapter>>(output)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.guid.starts_with('{'))
        .collect()
}

pub(super) fn enable_adapter_script(guid: &str) -> String {
    format!(
        "Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq {} | Enable-NetAdapter -Confirm:$false -ErrorAction Stop",
        ps_single_quoted(guid)
    )
}
