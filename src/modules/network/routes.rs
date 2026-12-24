//! Default IPv4 route hygiene diagnostic check and opt-in cleanup.
//!
//! Uninstalled or crashed VPN clients and virtual tunnel drivers can leave
//! behind an orphaned `0.0.0.0/0` default route bound to a **disconnected**
//! virtual/VPN adapter. When that stale route has an effective metric
//! (`RouteMetric + InterfaceMetric`) lower than or equal to a connected
//! physical adapter's default route — or is the only default route while a
//! physical adapter is `Up` — Windows sends internet traffic into the dead
//! tunnel instead of the working physical interface.
//!
//! Safety invariants:
//! - Active/connected VPN tunnels (`Status == "Up"`, `MediaConnectionState ==
//!   Connected`, or `IPInterface.ConnectionState == Connected`) are **never**
//!   flagged or modified.
//! - High-metric disconnected routes that do not compete with the active
//!   physical default route are ignored.
//! - Every auto-removable route finding is `RiskScore::High` (starts unticked),
//!   pinned to [`RepairPhase::NetworkAndTime`], re-verifies that the adapter is
//!   still disconnected before calling `Remove-NetRoute`, and reads the routing
//!   table back afterward to confirm removal.
//! - Ambiguous routes (e.g. an orphaned interface index absent from
//!   `Get-NetAdapter` or an invalid next hop) are reported as advice-only
//!   ([`BY_HAND`]) and never auto-deleted.
//! - Failed, refused, or malformed queries record [`NOT_CHECKED`] in
//!   [`Unchecked`] and never report healthy.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::modules::network::adapters::{guid_slug, slug};
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Issue ID prefix for stale/orphaned default route findings.
pub const ISSUE_PREFIX: &str = "net_stale_route_";

/// User-facing `not_checked` note when Windows did not report adapters, IP
/// interfaces, or routes cleanly.
pub const NOT_CHECKED: &str = "Default network routes were not checked: Windows did not report the routing table or adapters.";

/// Language-neutral PowerShell query collecting adapters (including hidden
/// disconnected VPN/tunnel adapters), IPv4 interfaces, and IPv4 `0.0.0.0/0`
/// default routes as compact JSON.
///
/// Uses `-ErrorAction Stop` on `Get-NetAdapter`, `Get-NetIPInterface`, and
/// `Get-NetRoute` so refused/broken CIM queries fail with a non-zero exit code
/// instead of returning an empty routing table that looks healthy.
pub(crate) const ROUTES_QUERY_SCRIPT: &str = "\
$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object InterfaceIndex, Name, InterfaceDescription, Status, AdminStatus, Virtual, HardwareInterface, MediaConnectionState, InterfaceGuid); \
$ifaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, ConnectionState, InterfaceMetric); \
$routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Select-Object DestinationPrefix, NextHop, InterfaceIndex, InterfaceAlias, RouteMetric, InterfaceMetric, Store, State); \
@{ Adapters = $adapters; Interfaces = $ifaces; Routes = $routes } | ConvertTo-Json -Depth 4 -Compress";

/// Media connection state reported by `Get-NetAdapter` (`MediaConnectionState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaState {
    Unknown,
    Connected,
    Disconnected,
}

/// IPv4 interface connection state reported by `Get-NetIPInterface`
/// (`ConnectionState`: `0 = Disconnected`, `1 = Connected`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpConnectionState {
    Disconnected,
    Connected,
}

/// One network adapter from `Get-NetAdapter -IncludeHidden`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetAdapterInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_index: u32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_description: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub status: String,
    #[serde(default)]
    pub virtual_adapter: Option<bool>,
    #[serde(default)]
    pub hardware_interface: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_media_state")]
    pub media_connection_state: Option<MediaState>,
    #[serde(default)]
    pub interface_guid: Option<String>,
}

impl NetAdapterInfo {
    /// True for physical hardware NICs, falling back to name/description
    /// heuristics when CIM omits both `HardwareInterface` and `Virtual`.
    pub fn is_physical(&self) -> bool {
        match (self.hardware_interface, self.virtual_adapter) {
            (Some(true), _) => true,
            (Some(false), _) => false,
            (None, Some(false)) => true,
            (None, Some(true)) => false,
            (None, None) => !looks_like_vpn_or_virtual(&self.interface_description, &self.name),
        }
    }

    pub fn is_virtual_or_tunnel(&self) -> bool {
        !self.is_physical() || looks_like_vpn_or_virtual(&self.interface_description, &self.name)
    }

    /// True when the adapter is actively connected (`Up`) and neither media
    /// nor IPv4 interface state reports `Disconnected`.
    pub fn is_connected(&self, iface: Option<&NetIpInterfaceInfo>) -> bool {
        self.status.eq_ignore_ascii_case("Up")
            && self.media_connection_state != Some(MediaState::Disconnected)
            && iface.is_none_or(|i| i.connection_state != Some(IpConnectionState::Disconnected))
    }

    /// True ONLY when every available signal agrees the adapter is disconnected
    /// / disabled / not present. Any `Up`, `Dormant`, or `Connected` signal
    /// returns `false` so active VPN tunnels are never touched.
    pub fn is_definitely_disconnected(&self, iface: Option<&NetIpInterfaceInfo>) -> bool {
        let status_disconnected = matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "disconnected" | "disabled" | "not present"
        );
        status_disconnected
            && self.media_connection_state != Some(MediaState::Connected)
            && iface.is_none_or(|i| i.connection_state != Some(IpConnectionState::Connected))
    }
}

/// One IPv4 interface entry from `Get-NetIPInterface`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetIpInterfaceInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_index: u32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_alias: String,
    #[serde(default, deserialize_with = "deserialize_ip_conn_state")]
    pub connection_state: Option<IpConnectionState>,
    #[serde(default)]
    pub interface_metric: Option<u32>,
}

/// One IPv4 `0.0.0.0/0` route from `Get-NetRoute`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetRouteInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub destination_prefix: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub next_hop: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_index: u32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub interface_alias: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub route_metric: u32,
    #[serde(default)]
    pub interface_metric: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_int")]
    pub store: Option<String>,
}

impl NetRouteInfo {
    /// Total Windows route selection metric (`RouteMetric + InterfaceMetric`).
    pub fn effective_metric(&self, iface: Option<&NetIpInterfaceInfo>) -> u64 {
        let if_metric = self
            .interface_metric
            .filter(|&m| m > 0)
            .or_else(|| iface.and_then(|i| i.interface_metric))
            .or(self.interface_metric)
            .unwrap_or(0);
        u64::from(self.route_metric) + u64::from(if_metric)
    }
}

/// Complete snapshot parsed from `ROUTES_QUERY_SCRIPT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub adapters: Vec<NetAdapterInfo>,
    pub interfaces: Vec<NetIpInterfaceInfo>,
    pub routes: Vec<NetRouteInfo>,
}

/// Why a disconnected default route is considered a traffic hijack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HijackReason {
    /// Its effective metric is lower than or equal to the connected physical
    /// adapter's default route metric.
    LowerOrEqualMetric { physical_metric: u64 },
    /// No connected adapter has a `0.0.0.0/0` default route while a physical
    /// adapter is `Up`, leaving only the disconnected route as a blackhole.
    SoleBlackholeRoute,
}

/// A detected stale/orphaned `0.0.0.0/0` default route finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleRouteFinding {
    pub issue_id: String,
    pub interface_index: u32,
    pub adapter_name: String,
    pub adapter_description: String,
    pub adapter_status: String,
    pub adapter_guid: Option<String>,
    pub next_hop: String,
    pub route_metric: u32,
    pub interface_metric: u32,
    pub effective_metric: u64,
    pub physical_adapter_name: String,
    pub reason: HijackReason,
    /// When `true`, WinMedic cannot safely target this route automatically
    /// (e.g. missing adapter record or invalid next hop), so the finding is
    /// emitted as advice-only (`BY_HAND`).
    pub ambiguous: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNetAdapterInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    interface_index: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    interface_description: Option<String>,
    #[serde(default)]
    status: Option<String>,
    // PowerShell emits `Virtual`, renamed here to avoid Rust's reserved keyword.
    #[serde(rename = "Virtual", default)]
    virtual_adapter: Option<bool>,
    #[serde(default)]
    hardware_interface: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_media_state")]
    media_connection_state: Option<MediaState>,
    #[serde(default)]
    interface_guid: Option<String>,
}

impl From<RawNetAdapterInfo> for NetAdapterInfo {
    fn from(raw: RawNetAdapterInfo) -> Self {
        Self {
            interface_index: raw.interface_index,
            name: raw.name.unwrap_or_default(),
            interface_description: raw.interface_description.unwrap_or_default(),
            status: raw.status.unwrap_or_default(),
            virtual_adapter: raw.virtual_adapter,
            hardware_interface: raw.hardware_interface,
            media_connection_state: raw.media_connection_state,
            interface_guid: raw.interface_guid,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawRouteSnapshot {
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    adapters: Vec<RawNetAdapterInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    interfaces: Vec<NetIpInterfaceInfo>,
    #[serde(default, deserialize_with = "deserialize_one_or_many")]
    routes: Vec<NetRouteInfo>,
}

/// Parse the JSON snapshot printed by `ROUTES_QUERY_SCRIPT`.
pub fn parse_route_snapshot(json: &str) -> Result<RouteSnapshot, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Err("route query returned empty output".to_string());
    }
    let raw: RawRouteSnapshot = serde_json::from_str(trimmed)
        .map_err(|err| format!("route query JSON could not be parsed: {err}"))?;
    Ok(RouteSnapshot {
        adapters: raw.adapters.into_iter().map(Into::into).collect(),
        interfaces: raw.interfaces,
        routes: raw.routes,
    })
}

/// Analyze a [`RouteSnapshot`] and return any stale/orphaned `0.0.0.0/0`
/// default routes on disconnected virtual/VPN adapters that hijack traffic
/// while a physical adapter is connected.
pub fn detect_stale_routes(snapshot: &RouteSnapshot) -> Vec<StaleRouteFinding> {
    let adapters_by_idx: HashMap<u32, &NetAdapterInfo> = snapshot
        .adapters
        .iter()
        .map(|a| (a.interface_index, a))
        .collect();
    let ifaces_by_idx: HashMap<u32, &NetIpInterfaceInfo> = snapshot
        .interfaces
        .iter()
        .map(|i| (i.interface_index, i))
        .collect();

    // Require at least one connected physical adapter; on an offline machine
    // we do not guess about leftover routes.
    let connected_physical: Vec<&NetAdapterInfo> = snapshot
        .adapters
        .iter()
        .filter(|a| {
            a.is_physical() && a.is_connected(ifaces_by_idx.get(&a.interface_index).copied())
        })
        .collect();
    if connected_physical.is_empty() {
        return Vec::new();
    }

    let default_routes: Vec<&NetRouteInfo> = snapshot
        .routes
        .iter()
        .filter(|r| r.destination_prefix.trim() == "0.0.0.0/0")
        .filter(|r| !is_loopback_route(r, adapters_by_idx.get(&r.interface_index).copied()))
        .collect();

    // Lowest effective metric among 0.0.0.0/0 routes on connected physical adapters.
    let best_physical_route = default_routes
        .iter()
        .filter_map(|r| {
            let adapter = adapters_by_idx.get(&r.interface_index).copied()?;
            let iface = ifaces_by_idx.get(&r.interface_index).copied();
            if adapter.is_physical() && adapter.is_connected(iface) {
                Some((r.effective_metric(iface), adapter.name.as_str()))
            } else {
                None
            }
        })
        .min_by_key(|(metric, _)| *metric);

    // Whether ANY connected adapter (physical or active VPN) holds a default route.
    let any_connected_default_route = default_routes.iter().any(|r| {
        adapters_by_idx
            .get(&r.interface_index)
            .copied()
            .is_some_and(|a| a.is_connected(ifaces_by_idx.get(&r.interface_index).copied()))
    });

    let fallback_physical_name = connected_physical[0].name.as_str();
    let mut findings = Vec::new();

    for route in default_routes {
        let iface = ifaces_by_idx.get(&route.interface_index).copied();
        let adapter = adapters_by_idx.get(&route.interface_index).copied();

        let (adapter_name, adapter_description, adapter_status, adapter_guid, ambiguous_adapter) =
            match adapter {
                Some(a) => {
                    // CRITICAL: Never flag physical NICs or active/connected adapters.
                    if !a.is_virtual_or_tunnel() || !a.is_definitely_disconnected(iface) {
                        continue;
                    }
                    let name = if a.name.trim().is_empty() {
                        route.interface_alias.clone()
                    } else {
                        a.name.clone()
                    };
                    (
                        name,
                        a.interface_description.clone(),
                        a.status.clone(),
                        a.interface_guid.clone(),
                        false,
                    )
                }
                None => {
                    // Orphaned interface index absent from Get-NetAdapter: only
                    // flag as advice-only when Get-NetIPInterface explicitly
                    // reports Disconnected (never if Connected or unknown).
                    let explicitly_disconnected = iface.is_some_and(|i| {
                        i.connection_state == Some(IpConnectionState::Disconnected)
                    });
                    if !explicitly_disconnected {
                        continue;
                    }
                    let name = if route.interface_alias.trim().is_empty() {
                        format!("Interface #{}", route.interface_index)
                    } else {
                        route.interface_alias.clone()
                    };
                    (
                        name,
                        "Orphaned interface (not listed in Get-NetAdapter)".to_string(),
                        "Disconnected".to_string(),
                        None,
                        true,
                    )
                }
            };

        let effective = route.effective_metric(iface);
        let iface_metric = route
            .interface_metric
            .filter(|&m| m > 0)
            .or_else(|| iface.and_then(|i| i.interface_metric))
            .or(route.interface_metric)
            .unwrap_or(0);

        let (reason, physical_adapter_name) = match best_physical_route {
            Some((phys_metric, phys_name)) if effective <= phys_metric => (
                HijackReason::LowerOrEqualMetric {
                    physical_metric: phys_metric,
                },
                phys_name.to_string(),
            ),
            Some(_) => {
                // Disconnected route has a strictly worse (higher) metric than
                // the active physical adapter, so Windows ignores it.
                continue;
            }
            None if !any_connected_default_route => (
                HijackReason::SoleBlackholeRoute,
                fallback_physical_name.to_string(),
            ),
            None => {
                // An active VPN holds the default route while Ethernet has none:
                // leave alone to avoid interfering with active tunnel routing.
                continue;
            }
        };

        let valid_next_hop = route
            .next_hop
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .is_some_and(|ip| !ip.is_loopback());
        let ambiguous = ambiguous_adapter || route.interface_index == 0 || !valid_next_hop;
        let issue_id = route_issue_id(
            adapter_guid.as_deref(),
            route.interface_index,
            route.next_hop.trim(),
        );

        findings.push(StaleRouteFinding {
            issue_id,
            interface_index: route.interface_index,
            adapter_name,
            adapter_description,
            adapter_status,
            adapter_guid,
            next_hop: route.next_hop.trim().to_string(),
            route_metric: route.route_metric,
            interface_metric: iface_metric,
            effective_metric: effective,
            physical_adapter_name,
            reason,
            ambiguous,
        });
    }

    findings.sort_by(|a, b| a.issue_id.cmp(&b.issue_id));
    findings.dedup_by(|a, b| a.issue_id == b.issue_id);
    findings
}

/// Stable issue ID for a stale default route finding.
pub fn route_issue_id(adapter_guid: Option<&str>, interface_index: u32, next_hop: &str) -> String {
    let iface_part = adapter_guid
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(guid_slug)
        .unwrap_or_else(|| format!("if{interface_index}"));
    let hop_part = if next_hop.is_empty() {
        "none".to_string()
    } else {
        slug(next_hop)
    };
    format!("{ISSUE_PREFIX}{iface_part}_{hop_part}")
}

/// Build the safe PowerShell script that removes ONLY one specific IPv4
/// `0.0.0.0/0` route on `interface_index` via `next_hop` (active and
/// persistent store).
///
/// The ActiveStore removal uses `-ErrorAction Stop` so genuine errors abort
/// with a non-zero exit code. The follow-up PersistentStore cleanup ignores
/// `ObjectNotFound` (standard for dynamic VPN/tunnel routes that only exist in
/// `ActiveStore`) and finishes with `exit 0` so Windows PowerShell 5.1 does not
/// exit with code 1 when `$?` was set to `$false` by a missing persistent entry.
pub(crate) fn remove_route_script(interface_index: u32, next_hop: &str) -> String {
    let quoted_hop = ps_single_quoted(next_hop);
    format!(
        "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {interface_index} -NextHop {quoted_hop} -AddressFamily IPv4 -Confirm:$false -ErrorAction Stop; \
         try {{ Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {interface_index} -NextHop {quoted_hop} -AddressFamily IPv4 -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop }} \
         catch {{ if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {{ throw }} }}; \
         exit 0"
    )
}

/// Query the live routing snapshot via [`CommandRunner`].
pub async fn query_route_snapshot(runner: &dyn CommandRunner) -> Result<RouteSnapshot, String> {
    let out = runner
        .query_powershell(ROUTES_QUERY_SCRIPT, Duration::from_secs(20))
        .await?;
    if !out.success {
        return Err(format!(
            "the route hygiene query failed (exit code {:?}): {}",
            out.exit_code,
            out.stderr.lines().next().unwrap_or("").trim()
        ));
    }
    parse_route_snapshot(&out.stdout)
}

/// Scan entry point called by `NetworkModule::scan`.
pub(crate) async fn scan_routes(runner: &dyn CommandRunner, not_checked: &Unchecked) -> Vec<Issue> {
    let snapshot = match query_route_snapshot(runner).await {
        Ok(snapshot) => snapshot,
        Err(_) => {
            not_checked.push(NOT_CHECKED);
            return Vec::new();
        }
    };

    detect_stale_routes(&snapshot)
        .into_iter()
        .map(finding_to_issue)
        .collect()
}

/// Repair entry point called by `NetworkModule::fix` for IDs starting with
/// [`ISSUE_PREFIX`].
///
/// Re-queries the live routing table and adapters first so a VPN that
/// reconnected between scan and repair is never touched, removes the single
/// targeted stale `0.0.0.0/0` route, and reads back the routing table to verify
/// the route is gone.
pub(crate) async fn fix_stale_route(
    runner: &dyn CommandRunner,
    issue_id: &str,
) -> Result<String, String> {
    if !issue_id.starts_with(ISSUE_PREFIX) {
        return Err(format!("Unknown route issue ID: {issue_id}"));
    }

    let before = query_route_snapshot(runner).await?;
    let Some(finding) = detect_stale_routes(&before)
        .into_iter()
        .find(|f| f.issue_id == issue_id)
    else {
        return Ok(
            "The stale default route is no longer present (or its adapter is now connected) - nothing was changed."
                .to_string(),
        );
    };

    if finding.ambiguous {
        return Err(format!(
            "Refusing to remove the default route on '{}' (InterfaceIndex {}) automatically because the adapter or next hop ('{}') is ambiguous. Review the routing table manually with 'Get-NetRoute -DestinationPrefix 0.0.0.0/0'.",
            finding.adapter_name, finding.interface_index, finding.next_hop
        ));
    }

    let script = remove_route_script(finding.interface_index, &finding.next_hop);
    let out = runner
        .run_powershell(&script, Duration::from_secs(20))
        .await?;
    if !out.success {
        return Err(format!(
            "Remove-NetRoute failed for '{}' (InterfaceIndex {}, NextHop {}, exit code {:?}): {}",
            finding.adapter_name,
            finding.interface_index,
            finding.next_hop,
            out.exit_code,
            out.stderr.lines().next().unwrap_or("").trim()
        ));
    }

    // Read-back verification: confirm the exact stale route disappeared.
    let after = query_route_snapshot(runner).await.map_err(|err| {
        format!(
            "Remove-NetRoute ran, but the routing table could not be read back to verify removal: {err}"
        )
    })?;
    let still_present = after.routes.iter().any(|r| {
        r.destination_prefix.trim() == "0.0.0.0/0"
            && r.interface_index == finding.interface_index
            && r.next_hop.trim().eq_ignore_ascii_case(&finding.next_hop)
    });
    if still_present {
        return Err(format!(
            "Remove-NetRoute ran, but the 0.0.0.0/0 default route via {} on disconnected adapter '{}' (InterfaceIndex {}) is still present. A VPN client service or policy may be recreating it.",
            finding.next_hop, finding.adapter_name, finding.interface_index
        ));
    }

    Ok(format!(
        "Removed the stale 0.0.0.0/0 default route via {} on disconnected adapter '{}' (InterfaceIndex {}). To recreate it manually if needed, reconnect the VPN client or run: New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {} -NextHop {} -RouteMetric {} -PolicyStore ActiveStore",
        finding.next_hop,
        finding.adapter_name,
        finding.interface_index,
        finding.interface_index,
        finding.next_hop,
        finding.route_metric
    ))
}

fn finding_to_issue(f: StaleRouteFinding) -> Issue {
    let reason_text = match f.reason {
        HijackReason::LowerOrEqualMetric { physical_metric } => format!(
            "Its effective metric ({} = RouteMetric {} + InterfaceMetric {}) is lower than or equal to the connected physical adapter '{}' (effective metric {}), so Windows prefers the dead tunnel route over the working connection.",
            f.effective_metric,
            f.route_metric,
            f.interface_metric,
            f.physical_adapter_name,
            physical_metric
        ),
        HijackReason::SoleBlackholeRoute => format!(
            "No connected adapter holds a 0.0.0.0/0 default route while physical adapter '{}' is up, leaving this disconnected route as a traffic blackhole.",
            f.physical_adapter_name
        ),
    };

    let details = format!(
        "DestinationPrefix: 0.0.0.0/0\nNextHop: {}\nInterfaceIndex: {}\nAdapter: {}\nDescription: {}\nStatus: {}\nRouteMetric: {}\nInterfaceMetric: {}\nEffectiveMetric: {}\nConnected physical adapter: {}",
        f.next_hop,
        f.interface_index,
        f.adapter_name,
        if f.adapter_description.is_empty() {
            "(none)"
        } else {
            &f.adapter_description
        },
        f.adapter_status,
        f.route_metric,
        f.interface_metric,
        f.effective_metric,
        f.physical_adapter_name
    );

    if f.ambiguous {
        return Issue::new(
            f.issue_id,
            "network",
            format!(
                "Stale default route on disconnected interface '{}'",
                f.adapter_name
            ),
            "Network & DNS",
            Severity::Warning,
            RiskScore::High,
            format!(
                "A 0.0.0.0/0 default route is bound to disconnected interface '{}', which can hijack internet traffic away from '{}'. {reason_text} Because the interface or next-hop record is ambiguous, WinMedic will not delete this route automatically.",
                f.adapter_name, f.physical_adapter_name
            ),
            details,
            "Inspect the routing table manually and remove the orphaned 0.0.0.0/0 route if no longer needed",
            vec![
                format!(
                    "{BY_HAND}Run 'Get-NetRoute -DestinationPrefix 0.0.0.0/0' in an elevated PowerShell window to review active routes"
                ),
                format!(
                    "{BY_HAND}Disconnect/reinstall the stale VPN client or remove the orphaned route for InterfaceIndex {} with Remove-NetRoute",
                    f.interface_index
                ),
            ],
        )
        .with_advice_only()
        .with_repair_phase(RepairPhase::NetworkAndTime)
        .with_benefit(RepairBenefit::Internet);
    }

    let mut issue = Issue::new(
        f.issue_id,
        "network",
        format!(
            "Stale default route on disconnected VPN/virtual adapter '{}'",
            f.adapter_name
        ),
        "Network & DNS",
        Severity::Warning,
        RiskScore::High,
        format!(
            "A leftover 0.0.0.0/0 default route via {} is still bound to the disconnected virtual/VPN adapter '{}' ({}). {reason_text} Uninstalled or crashed VPN clients commonly leave such routes behind. Left unselected so you can verify you do not intentionally keep this route for an inactive VPN profile.",
            f.next_hop, f.adapter_name, f.adapter_status
        ),
        details,
        format!(
            "Remove the stale 0.0.0.0/0 default route on disconnected adapter '{}' (Remove-NetRoute)",
            f.adapter_name
        ),
        vec![
            format!(
                "Confirm '{}' is still disconnected before making changes",
                f.adapter_name
            ),
            format!(
                "Run Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {} -NextHop '{}' -AddressFamily IPv4",
                f.interface_index, f.next_hop
            ),
            "Read back the IPv4 routing table to verify the stale route is removed".to_string(),
        ],
    )
    .with_repair_phase(RepairPhase::NetworkAndTime)
    .with_benefit(RepairBenefit::Internet);
    issue.is_selected = false;
    issue
}

fn is_loopback_route(route: &NetRouteInfo, adapter: Option<&NetAdapterInfo>) -> bool {
    if route
        .interface_alias
        .to_ascii_lowercase()
        .contains("loopback")
    {
        return true;
    }
    if let Some(a) = adapter
        && (a.name.to_ascii_lowercase().contains("loopback")
            || a.interface_description
                .to_ascii_lowercase()
                .contains("loopback"))
    {
        return true;
    }
    route
        .next_hop
        .trim()
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn looks_like_vpn_or_virtual(description: &str, name: &str) -> bool {
    let combined = format!(
        "{} {}",
        description.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    );
    const KEYWORDS: &[&str] = &[
        "vpn",
        "wireguard",
        "wintun",
        "openvpn",
        "tap-windows",
        "tailscale",
        "nordlynx",
        "mullvad",
        "protonvpn",
        "zerotier",
        "anyconnect",
        "globalprotect",
        "fortinet",
        "fortissl",
        "pulse secure",
        "juniper",
        "sonicwall",
        "wan miniport",
        "tunnel",
        "virtual",
        "hyper-v",
    ];
    KEYWORDS.iter().any(|kw| combined.contains(kw))
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if item.is_null() {
                    continue;
                }
                out.push(serde_json::from_value(item).map_err(serde::de::Error::custom)?);
            }
            Ok(out)
        }
        other => Ok(vec![
            serde_json::from_value(other).map_err(serde::de::Error::custom)?,
        ]),
    }
}

fn deserialize_media_state<'de, D>(deserializer: D) -> Result<Option<MediaState>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(0) => Some(MediaState::Unknown),
            Some(1) => Some(MediaState::Connected),
            Some(2) => Some(MediaState::Disconnected),
            _ => None,
        },
        Some(serde_json::Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "0" | "unknown" => Some(MediaState::Unknown),
            "1" | "connected" => Some(MediaState::Connected),
            "2" | "disconnected" => Some(MediaState::Disconnected),
            _ => None,
        },
        _ => None,
    })
}

fn deserialize_ip_conn_state<'de, D>(deserializer: D) -> Result<Option<IpConnectionState>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(0) => Some(IpConnectionState::Disconnected),
            Some(1) => Some(IpConnectionState::Connected),
            _ => None,
        },
        Some(serde_json::Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "0" | "disconnected" => Some(IpConnectionState::Disconnected),
            "1" | "connected" => Some(IpConnectionState::Connected),
            _ => None,
        },
        _ => None,
    })
}

fn deserialize_opt_string_or_int<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::decode::{CodePage, decode_output_in};

    const REAL_ROUTES_SNAPSHOT: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_routes_snapshot.bin");

    #[test]
    fn parses_real_captured_routes_snapshot_through_decode_without_false_positives() {
        let decoded = decode_output_in(REAL_ROUTES_SNAPSHOT, CodePage::of("powershell"));
        let snap = parse_route_snapshot(&decoded).expect("real snapshot JSON parses");
        assert!(!snap.adapters.is_empty());
        assert!(!snap.interfaces.is_empty());
        assert!(!snap.routes.is_empty());
        assert!(
            snap.routes.iter().all(|r| r.store.is_some()),
            "real Get-NetRoute capture includes Store field"
        );
        // Live host has Ethernet Up + active Radmin VPN Up -> must produce zero findings.
        assert!(detect_stale_routes(&snap).is_empty());
    }

    const HEALTHY_JSON: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek Gaming 2.5GbE Family Controller","Status":"Up","AdminStatus":1,"Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"}
        ],
        "Interfaces": [
            {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":20}
        ],
        "Routes": [
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.178.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":20,"PolicyStore":null,"State":0}
        ]
    }"#;

    const ACTIVE_VPN_JSON: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek Gaming 2.5GbE Family Controller","Status":"Up","AdminStatus":1,"Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
            {"InterfaceIndex":21,"Name":"Mullvad","InterfaceDescription":"WireGuard Tunnel","Status":"Up","AdminStatus":1,"Virtual":true,"HardwareInterface":false,"MediaConnectionState":1,"InterfaceGuid":"{11111111-2222-3333-4444-555555555555}"}
        ],
        "Interfaces": [
            {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":25},
            {"InterfaceIndex":21,"InterfaceAlias":"Mullvad","ConnectionState":1,"InterfaceMetric":5}
        ],
        "Routes": [
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.178.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25,"PolicyStore":null},
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"0.0.0.0","InterfaceIndex":21,"InterfaceAlias":"Mullvad","RouteMetric":0,"InterfaceMetric":5,"PolicyStore":null}
        ]
    }"#;

    const DISCONNECTED_VPN_HIGH_METRIC_JSON: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek Gaming 2.5GbE Family Controller","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
            {"InterfaceIndex":3,"Name":"Radmin VPN","InterfaceDescription":"Famatech Radmin VPN Ethernet Adapter","Status":"Disconnected","Virtual":true,"HardwareInterface":false,"MediaConnectionState":0,"InterfaceGuid":"{185843A9-23F8-4934-A3C7-D269404861F5}"}
        ],
        "Interfaces": [
            {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":20},
            {"InterfaceIndex":3,"InterfaceAlias":"Radmin VPN","ConnectionState":0,"InterfaceMetric":1}
        ],
        "Routes": [
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.178.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":20},
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"26.0.0.1","InterfaceIndex":3,"InterfaceAlias":"Radmin VPN","RouteMetric":9256,"InterfaceMetric":1}
        ]
    }"#;

    const STALE_HIJACKING_VPN_JSON: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek Gaming 2.5GbE Family Controller","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
            {"InterfaceIndex":22,"Name":"OldVPN","InterfaceDescription":"TAP-Windows Adapter V9","Status":"Disconnected","Virtual":true,"HardwareInterface":false,"MediaConnectionState":2,"InterfaceGuid":"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"}
        ],
        "Interfaces": [
            {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":25},
            {"InterfaceIndex":22,"InterfaceAlias":"OldVPN","ConnectionState":0,"InterfaceMetric":5}
        ],
        "Routes": [
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25},
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"10.8.0.1","InterfaceIndex":22,"InterfaceAlias":"OldVPN","RouteMetric":0,"InterfaceMetric":5}
        ]
    }"#;

    const SOLE_BLACKHOLE_JSON: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Wi-Fi","InterfaceDescription":"Intel Wi-Fi 6E AX211","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
            {"InterfaceIndex":30,"Name":"DeadTunnel","InterfaceDescription":"Wintun Userspace Tunnel","Status":"Disabled","Virtual":true,"HardwareInterface":false,"MediaConnectionState":0,"InterfaceGuid":"{99999999-8888-7777-6666-555555555555}"}
        ],
        "Interfaces": [
            {"InterfaceIndex":16,"InterfaceAlias":"Wi-Fi","ConnectionState":1,"InterfaceMetric":35},
            {"InterfaceIndex":30,"InterfaceAlias":"DeadTunnel","ConnectionState":0,"InterfaceMetric":5}
        ],
        "Routes": [
            {"DestinationPrefix":"0.0.0.0/0","NextHop":"0.0.0.0","InterfaceIndex":30,"InterfaceAlias":"DeadTunnel","RouteMetric":0,"InterfaceMetric":5}
        ]
    }"#;

    #[test]
    fn healthy_system_produces_no_findings() {
        let snap = parse_route_snapshot(HEALTHY_JSON).unwrap();
        assert!(detect_stale_routes(&snap).is_empty());
    }

    #[test]
    fn active_vpn_with_lower_metric_is_never_flagged() {
        let snap = parse_route_snapshot(ACTIVE_VPN_JSON).unwrap();
        assert!(
            detect_stale_routes(&snap).is_empty(),
            "active/connected VPN must never be flagged"
        );
    }

    #[test]
    fn disconnected_vpn_with_higher_metric_is_not_flagged() {
        let snap = parse_route_snapshot(DISCONNECTED_VPN_HIGH_METRIC_JSON).unwrap();
        assert!(detect_stale_routes(&snap).is_empty());
    }

    #[test]
    fn conflicting_connected_ip_interface_is_not_flagged() {
        // Adapter reports Disconnected, but Get-NetIPInterface reports Connected (1):
        // never touch an adapter with conflicting connectivity state.
        let conflicting = STALE_HIJACKING_VPN_JSON.replace(
            r#"{"InterfaceIndex":22,"InterfaceAlias":"OldVPN","ConnectionState":0,"InterfaceMetric":5}"#,
            r#"{"InterfaceIndex":22,"InterfaceAlias":"OldVPN","ConnectionState":1,"InterfaceMetric":5}"#,
        );
        let snap = parse_route_snapshot(&conflicting).unwrap();
        assert!(detect_stale_routes(&snap).is_empty());
    }

    #[test]
    fn offline_machine_with_no_connected_physical_adapter_is_not_flagged() {
        let offline =
            STALE_HIJACKING_VPN_JSON.replace(r#""Status":"Up""#, r#""Status":"Disconnected""#);
        let snap = parse_route_snapshot(&offline).unwrap();
        assert!(detect_stale_routes(&snap).is_empty());
    }

    #[test]
    fn detects_stale_hijacking_vpn_route_and_sole_blackhole_route() {
        let snap = parse_route_snapshot(STALE_HIJACKING_VPN_JSON).unwrap();
        let findings = detect_stale_routes(&snap);
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.interface_index, 22);
        assert_eq!(f.adapter_name, "OldVPN");
        assert_eq!(f.next_hop, "10.8.0.1");
        assert_eq!(f.effective_metric, 5);
        assert_eq!(
            f.reason,
            HijackReason::LowerOrEqualMetric {
                physical_metric: 25
            }
        );
        assert!(!f.ambiguous);

        let blackhole_snap = parse_route_snapshot(SOLE_BLACKHOLE_JSON).unwrap();
        let blackhole = detect_stale_routes(&blackhole_snap);
        assert_eq!(blackhole.len(), 1);
        assert_eq!(blackhole[0].reason, HijackReason::SoleBlackholeRoute);
        assert!(!blackhole[0].ambiguous);
    }

    #[test]
    fn handles_single_json_object_without_array_wrapper() {
        // PowerShell 5.1 ConvertTo-Json can emit a single object instead of a 1-element array.
        let single_obj = r#"{
            "Adapters": {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1},
            "Interfaces": {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":20},
            "Routes": {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":20}
        }"#;
        let snap = parse_route_snapshot(single_obj).unwrap();
        assert_eq!(snap.adapters.len(), 1);
        assert_eq!(snap.interfaces.len(), 1);
        assert_eq!(snap.routes.len(), 1);
        assert!(detect_stale_routes(&snap).is_empty());
    }

    #[test]
    fn orphaned_interface_missing_from_adapters_becomes_advice_only() {
        let json = r#"{
            "Adapters": [
                {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1}
            ],
            "Interfaces": [
                {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":25},
                {"InterfaceIndex":99,"InterfaceAlias":"GhostTunnel","ConnectionState":0,"InterfaceMetric":1}
            ],
            "Routes": [
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25},
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"10.99.0.1","InterfaceIndex":99,"InterfaceAlias":"GhostTunnel","RouteMetric":0,"InterfaceMetric":1}
            ]
        }"#;
        let snap = parse_route_snapshot(json).unwrap();
        let findings = detect_stale_routes(&snap);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].ambiguous);

        let issue = finding_to_issue(findings.into_iter().next().unwrap());
        assert!(issue.advice_only);
        assert!(!issue.is_selected);
        assert!(issue.fix_steps.iter().all(|s| s.starts_with(BY_HAND)));
    }

    #[tokio::test]
    async fn scan_emits_high_risk_unticked_issue_in_phase_1() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetRoute", CmdOutput::ok(STALE_HIJACKING_VPN_JSON));
        let unchecked = Unchecked::default();

        let issues = scan_routes(&mock, &unchecked).await;
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert!(issue.id.starts_with(ISSUE_PREFIX), "{}", issue.id);
        assert_eq!(issue.module_id, "network");
        assert_eq!(issue.severity, Severity::Warning);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected);
        assert!(!issue.requires_reboot);
        assert!(!issue.advice_only);
        assert_eq!(issue.effective_repair_phase(), RepairPhase::NetworkAndTime);
        assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
        assert!(unchecked.notes().is_empty());
    }

    #[tokio::test]
    async fn scan_marks_unchecked_when_query_fails_or_returns_invalid_json() {
        let mock_fail = MockCommandRunner::new();
        mock_fail.add_response("Get-NetRoute", CmdOutput::failed(1, "CIM failure"));
        let unchecked = Unchecked::default();
        assert!(scan_routes(&mock_fail, &unchecked).await.is_empty());
        assert_eq!(unchecked.notes(), vec![NOT_CHECKED.to_string()]);

        let mock_bad = MockCommandRunner::new();
        mock_bad.add_response("Get-NetRoute", CmdOutput::ok("not json"));
        let unchecked_bad = Unchecked::default();
        assert!(scan_routes(&mock_bad, &unchecked_bad).await.is_empty());
        assert_eq!(unchecked_bad.notes(), vec![NOT_CHECKED.to_string()]);
    }

    #[tokio::test]
    async fn fix_removes_stale_route_and_verifies_readback() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetRoute", CmdOutput::ok(STALE_HIJACKING_VPN_JSON));
        mock.add_response("Remove-NetRoute", CmdOutput::ok(""));
        mock.add_response_after(
            "Remove-NetRoute",
            "Get-NetRoute",
            CmdOutput::ok(HEALTHY_JSON),
        );

        let issue_id = route_issue_id(
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            22,
            "10.8.0.1",
        );
        let msg = fix_stale_route(&mock, &issue_id)
            .await
            .expect("repair succeeds");
        assert!(msg.contains("Removed the stale 0.0.0.0/0"), "{msg}");
        assert!(
            mock.executed().iter().any(|c| c.contains("Remove-NetRoute")
                && c.contains("-InterfaceIndex 22")
                && c.contains("-NextHop '10.8.0.1'")),
            "{:?}",
            mock.executed()
        );
    }

    #[tokio::test]
    async fn fix_skips_cleanly_if_vpn_reconnected_before_repair() {
        // User reconnected VPN between scan and fix -> adapter is now Up -> never remove!
        let reconnected = STALE_HIJACKING_VPN_JSON
            .replace(r#""Status":"Disconnected""#, r#""Status":"Up""#)
            .replace(r#""MediaConnectionState":2"#, r#""MediaConnectionState":1"#)
            .replace(r#""ConnectionState":0"#, r#""ConnectionState":1"#);
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetRoute", CmdOutput::ok(reconnected));

        let issue_id = route_issue_id(
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            22,
            "10.8.0.1",
        );
        let msg = fix_stale_route(&mock, &issue_id)
            .await
            .expect("reconnected VPN must not error or be modified");
        assert!(msg.contains("nothing was changed"), "{msg}");
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("Remove-NetRoute")),
            "must not call Remove-NetRoute on a reconnected VPN: {:?}",
            mock.executed()
        );
    }

    #[tokio::test]
    async fn fix_fails_honestly_if_route_remains_after_removal() {
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetRoute", CmdOutput::ok(STALE_HIJACKING_VPN_JSON));
        mock.add_response("Remove-NetRoute", CmdOutput::ok(""));

        let issue_id = route_issue_id(
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            22,
            "10.8.0.1",
        );
        let err = fix_stale_route(&mock, &issue_id)
            .await
            .expect_err("must fail when route persists");
        assert!(err.contains("still present"), "{err}");
    }

    #[test]
    fn remove_route_script_single_quotes_next_hop() {
        let script = remove_route_script(22, "10.8.0.1");
        assert!(script.contains("-InterfaceIndex 22"));
        assert!(script.contains("-NextHop '10.8.0.1'"));
        assert!(script.contains("-DestinationPrefix '0.0.0.0/0'"));
    }

    #[test]
    fn remove_route_script_handles_active_store_only_routes_cleanly() {
        let script = remove_route_script(22, "10.8.0.1");
        // ActiveStore removal must remain terminating so real errors fail.
        assert!(
            script.starts_with(
                "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex 22 -NextHop '10.8.0.1' -AddressFamily IPv4 -Confirm:$false -ErrorAction Stop;"
            ),
            "{script}"
        );
        // PersistentStore cleanup must catch ObjectNotFound and rethrow other
        // errors, ending with `exit 0` so PowerShell 5.1 exits cleanly when no
        // persistent route exists.
        assert!(script.contains("-PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop"));
        assert!(script.contains("ObjectNotFound"));
        assert!(script.contains("throw"));
        assert!(script.ends_with("exit 0"), "{script}");
        assert!(
            !script.contains("-ErrorAction SilentlyContinue"),
            "SilentlyContinue as final statement exits 1 in PowerShell 5.1: {script}"
        );
    }

    #[tokio::test]
    async fn fix_handles_active_store_only_route_and_propagates_active_store_failure() {
        let active_store_only = STALE_HIJACKING_VPN_JSON.replace(
            r#""NextHop":"10.8.0.1","InterfaceIndex":22,"InterfaceAlias":"OldVPN","RouteMetric":0,"InterfaceMetric":5"#,
            r#""NextHop":"10.8.0.1","InterfaceIndex":22,"InterfaceAlias":"OldVPN","RouteMetric":0,"InterfaceMetric":5,"Store":1"#,
        );
        let issue_id = route_issue_id(
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            22,
            "10.8.0.1",
        );

        // ActiveStore-only route removed cleanly with exit 0 -> read-back confirms gone.
        let mock_ok = MockCommandRunner::new();
        mock_ok.add_response("Get-NetRoute", CmdOutput::ok(&active_store_only));
        mock_ok.add_response("Remove-NetRoute", CmdOutput::ok(""));
        mock_ok.add_response_after(
            "Remove-NetRoute",
            "Get-NetRoute",
            CmdOutput::ok(HEALTHY_JSON),
        );
        let msg = fix_stale_route(&mock_ok, &issue_id)
            .await
            .expect("ActiveStore-only removal succeeds");
        assert!(msg.contains("Removed the stale 0.0.0.0/0"), "{msg}");
        assert!(
            mock_ok
                .executed()
                .iter()
                .any(|c| c.contains("ObjectNotFound") && c.ends_with("exit 0")),
            "{:?}",
            mock_ok.executed()
        );

        // Genuine ActiveStore failure (exit 1) must still fail honestly.
        let mock_fail = MockCommandRunner::new();
        mock_fail.add_response("Get-NetRoute", CmdOutput::ok(&active_store_only));
        mock_fail.add_response("Remove-NetRoute", CmdOutput::failed(1, "Access is denied."));
        let err = fix_stale_route(&mock_fail, &issue_id)
            .await
            .expect_err("genuine ActiveStore failure must return Err");
        assert!(err.contains("Remove-NetRoute failed"), "{err}");
        assert!(err.contains("Access is denied."), "{err}");
    }

    #[test]
    fn parse_route_snapshot_tolerates_json_null_properties_from_convert_to_json() {
        // PowerShell `Select-Object ... | ConvertTo-Json` emits explicit JSON `null`
        // for missing CIM properties (especially `InterfaceAlias` on orphaned routes).
        let json_with_nulls = r#"{
            "Adapters": [
                {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
                {"InterfaceIndex":40,"Name":null,"InterfaceDescription":null,"Status":null,"Virtual":null,"HardwareInterface":null,"MediaConnectionState":null,"InterfaceGuid":null}
            ],
            "Interfaces": [
                {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":25},
                {"InterfaceIndex":99,"InterfaceAlias":null,"ConnectionState":0,"InterfaceMetric":null}
            ],
            "Routes": [
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25,"Store":null},
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"10.99.0.1","InterfaceIndex":99,"InterfaceAlias":null,"RouteMetric":null,"InterfaceMetric":null,"Store":null},
                {"DestinationPrefix":null,"NextHop":null,"InterfaceIndex":null,"InterfaceAlias":null,"RouteMetric":null,"InterfaceMetric":null,"Store":null}
            ]
        }"#;
        let snap = parse_route_snapshot(json_with_nulls)
            .expect("explicit JSON nulls must not abort route snapshot parsing");
        assert_eq!(snap.adapters.len(), 2);
        assert_eq!(snap.interfaces.len(), 2);
        assert_eq!(snap.interfaces[1].interface_alias, "");
        assert_eq!(snap.routes.len(), 3);
        assert_eq!(snap.routes[1].interface_alias, "");
        assert_eq!(snap.routes[1].route_metric, 0);

        let findings = detect_stale_routes(&snap);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].interface_index, 99);
        assert_eq!(findings[0].adapter_name, "Interface #99");
        assert!(findings[0].ambiguous);
    }

    #[tokio::test]
    async fn scan_routes_handles_null_interface_alias_without_reporting_not_checked() {
        let json_with_null_alias = r#"{
            "Adapters": [
                {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1}
            ],
            "Interfaces": [
                {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":25},
                {"InterfaceIndex":99,"InterfaceAlias":null,"ConnectionState":0,"InterfaceMetric":1}
            ],
            "Routes": [
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25},
                {"DestinationPrefix":"0.0.0.0/0","NextHop":"10.99.0.1","InterfaceIndex":99,"InterfaceAlias":null,"RouteMetric":0,"InterfaceMetric":1}
            ]
        }"#;
        let mock = MockCommandRunner::new();
        mock.add_response("Get-NetRoute", CmdOutput::ok(json_with_null_alias));
        let unchecked = Unchecked::default();

        let issues = scan_routes(&mock, &unchecked).await;
        assert!(
            unchecked.notes().is_empty(),
            "null InterfaceAlias must not mark routes NOT_CHECKED: {:?}",
            unchecked.notes()
        );
        assert_eq!(issues.len(), 1);
        assert!(issues[0].advice_only);
        assert!(
            issues[0].title.contains("Interface #99"),
            "{}",
            issues[0].title
        );
    }
}
