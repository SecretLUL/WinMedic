/// Every physical adapter as `guid|status|admin status|dhcp|addresses|name`,
/// e.g. `{E9CE66A4-...}|Up|Up|Enabled|192.168.1.10|Ethernet`, switched off or
/// not. `Status`, `AdminStatus` and `Enabled` / `Disabled` are enum names,
/// printed the same in every display language. An adapter without an IPv4
/// interface, such as one that is switched off, leaves `dhcp` and
/// `addresses` empty. Virtual adapters are left out: VPN and Hyper-V
/// adapters sit on 169.254.x.x by design.
///
/// One script for both views of an adapter. They were two, each a PowerShell
/// start of its own that began with `Get-NetAdapter -Physical` and held one
/// of the four slots other modules queue for (#282).
pub(super) const ADAPTERS_SCRIPT: &str = "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $ip = Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; $addr = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object IPAddress) -join ','; '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.InterfaceGuid, $_.Status, $_.AdminStatus, $ip.Dhcp, $addr, $_.Name }";

/// The IPv4 setup of a physical adapter that is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterIpv4 {
    pub name: String,
    pub dhcp: bool,
    pub addresses: Vec<String>,
}

impl AdapterIpv4 {
    /// Set to DHCP and holding nothing but a self-assigned 169.254.x.x
    /// address: the adapter asked for an address and no DHCP server answered.
    /// Without DHCP the address is set by hand, and such an adapter is left
    /// alone — a direct cable to a device often runs on 169.254 on purpose.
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

/// The IPv4 setup of the adapters [`ADAPTERS_SCRIPT`] printed that are up.
pub fn parse_adapters(output: &str) -> Vec<AdapterIpv4> {
    connected_ipv4(&parse_physical_adapters(output))
}

/// The IPv4 setup of those among `adapters` that are up. An adapter that is
/// switched off or has no link has no address to judge.
pub(super) fn connected_ipv4(adapters: &[PhysicalAdapter]) -> Vec<AdapterIpv4> {
    adapters
        .iter()
        .filter(|adapter| adapter.is_up())
        .map(|adapter| AdapterIpv4 {
            name: adapter.name.clone(),
            dhcp: adapter.dhcp,
            addresses: adapter.addresses.clone(),
        })
        .collect()
}

/// Stable identifier token for an adapter, keyed on its `InterfaceGuid` so
/// non-ASCII or similar display names (e.g. `"Ethernet 2"` vs `"Ethernet-2"`)
/// never collide.
pub(super) fn guid_slug(guid: &str) -> String {
    slug(guid.trim_matches(['{', '}']))
}

/// A name or identifier normalized to lowercase ASCII alphanumerics and `_`.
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

pub(super) fn no_dhcp_issue_id(adapter: &PhysicalAdapter) -> String {
    format!("net_no_dhcp_{}", guid_slug(&adapter.guid))
}

pub(super) fn adapter_off_issue_id(adapter: &PhysicalAdapter) -> String {
    format!("net_adapter_disabled_{}", guid_slug(&adapter.guid))
}

pub(super) fn dead_dns_issue_id(adapter: &PhysicalAdapter) -> String {
    format!("net_static_dns_dead_{}", guid_slug(&adapter.guid))
}

/// Match an adapter by its GUID-keyed issue id, falling back to legacy
/// name-slug ids while preferring adapters that currently exhibit the fault.
pub(super) fn find_adapter_for_issue<F>(
    adapters: Vec<PhysicalAdapter>,
    issue_id: &str,
    prefix: &str,
    is_faulty: F,
) -> Option<PhysicalAdapter>
where
    F: Fn(&PhysicalAdapter) -> bool,
{
    let Some(token) = issue_id.strip_prefix(prefix) else {
        return None;
    };
    if let Some(pos) = adapters.iter().position(|a| guid_slug(&a.guid) == token) {
        return Some(adapters.into_iter().nth(pos).unwrap());
    }
    if let Some(pos) = adapters
        .iter()
        .position(|a| is_faulty(a) && slug(&a.name) == token)
    {
        return Some(adapters.into_iter().nth(pos).unwrap());
    }
    adapters.into_iter().find(|a| slug(&a.name) == token)
}

/// One line of [`ADAPTERS_SCRIPT`]'s output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalAdapter {
    pub guid: String,
    pub status: String,
    pub admin_status: String,
    /// IPv4 addresses come from DHCP; `false` also without an IPv4 interface.
    pub dhcp: bool,
    pub addresses: Vec<String>,
    pub name: String,
}

impl PhysicalAdapter {
    pub(super) fn is_up(&self) -> bool {
        self.status.eq_ignore_ascii_case("Up")
    }

    /// Switched off in Windows: under Network Connections, in Device Manager
    /// or with `Disable-NetAdapter`. Airplane mode and an unplugged cable
    /// leave `AdminStatus` up.
    pub fn switched_off(&self) -> bool {
        self.admin_status.eq_ignore_ascii_case("Down")
    }

    /// Up, set to DHCP, and holding nothing but a self-assigned 169.254.x.x
    /// address.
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

/// The adapters [`ADAPTERS_SCRIPT`] printed. The name comes last, so one
/// with a `|` in it still parses.
pub fn parse_physical_adapters(output: &str) -> Vec<PhysicalAdapter> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(6, '|');
            let guid = fields.next()?;
            let status = fields.next()?;
            let admin_status = fields.next()?;
            let dhcp = fields.next()?;
            let addresses = fields.next()?;
            let name = fields.next()?;
            guid.starts_with('{').then(|| PhysicalAdapter {
                guid: guid.to_string(),
                status: status.to_string(),
                admin_status: admin_status.to_string(),
                dhcp: dhcp.eq_ignore_ascii_case("Enabled"),
                addresses: addresses
                    .split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
                    .collect(),
                name: name.to_string(),
            })
        })
        .collect()
}

/// Switches on the physical adapter with this `InterfaceGuid`.
pub(super) fn enable_adapter_script(guid: &str) -> String {
    format!(
        "Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq {} | Enable-NetAdapter -Confirm:$false -ErrorAction Stop",
        crate::utils::cmd::ps_single_quoted(guid)
    )
}
