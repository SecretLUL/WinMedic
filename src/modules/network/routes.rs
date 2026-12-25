//! Default IPv4 route hygiene check and opt-in cleanup for stale VPN/virtual `0.0.0.0/0` routes.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::modules::network::adapters::{guid_slug, slug};
use crate::utils::cmd::{CommandRunner, ps_single_quoted};
use serde_json::Value;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

pub const ISSUE_PREFIX: &str = "net_stale_route_";
pub const NOT_CHECKED: &str = "Default network routes were not checked: Windows did not report the routing table or adapters.";
/// Uses `-ErrorAction Stop` so failed CIM queries exit non-zero instead of looking empty.
pub(crate) const ROUTES_QUERY_SCRIPT: &str = "$adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object InterfaceIndex, Name, InterfaceDescription, Status, AdminStatus, Virtual, HardwareInterface, MediaConnectionState, InterfaceGuid); $ifaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Select-Object InterfaceIndex, InterfaceAlias, ConnectionState, InterfaceMetric); $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | Select-Object DestinationPrefix, NextHop, InterfaceIndex, InterfaceAlias, RouteMetric, InterfaceMetric, Store, State); @{ Adapters = $adapters; Interfaces = $ifaces; Routes = $routes } | ConvertTo-Json -Depth 4 -Compress";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaState {
    Unknown,
    Connected,
    Disconnected,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpConnectionState {
    Disconnected,
    Connected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetAdapterInfo {
    pub interface_index: u32,
    pub name: String,
    pub interface_description: String,
    pub status: String,
    pub virtual_adapter: Option<bool>,
    pub hardware_interface: Option<bool>,
    pub media_connection_state: Option<MediaState>,
    pub interface_guid: Option<String>,
}

impl NetAdapterInfo {
    pub fn is_physical(&self) -> bool {
        self.hardware_interface
            .or(self.virtual_adapter.map(|v| !v))
            .unwrap_or_else(|| !looks_virtual(&self.interface_description, &self.name))
    }
    pub fn is_virtual_or_tunnel(&self) -> bool {
        !self.is_physical() || looks_virtual(&self.interface_description, &self.name)
    }
    pub fn is_connected(&self, iface: Option<&NetIpInterfaceInfo>) -> bool {
        self.status.eq_ignore_ascii_case("Up")
            && self.media_connection_state != Some(MediaState::Disconnected)
            && iface.is_none_or(|i| i.connection_state != Some(IpConnectionState::Disconnected))
    }
    /// Requires all signals to agree on disconnected/disabled/not present so active VPNs stay untouched.
    pub fn is_definitely_disconnected(&self, iface: Option<&NetIpInterfaceInfo>) -> bool {
        matches!(
            self.status.trim().to_ascii_lowercase().as_str(),
            "disconnected" | "disabled" | "not present"
        ) && self.media_connection_state != Some(MediaState::Connected)
            && iface.is_none_or(|i| i.connection_state != Some(IpConnectionState::Connected))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetIpInterfaceInfo {
    pub interface_index: u32,
    pub interface_alias: String,
    pub connection_state: Option<IpConnectionState>,
    pub interface_metric: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetRouteInfo {
    pub destination_prefix: String,
    pub next_hop: String,
    pub interface_index: u32,
    pub interface_alias: String,
    pub route_metric: u32,
    pub interface_metric: Option<u32>,
    pub store: Option<String>,
}

impl NetRouteInfo {
    fn if_metric(&self, iface: Option<&NetIpInterfaceInfo>) -> u32 {
        self.interface_metric
            .filter(|&m| m > 0)
            .or_else(|| iface.and_then(|i| i.interface_metric))
            .or(self.interface_metric)
            .unwrap_or(0)
    }
    pub fn effective_metric(&self, iface: Option<&NetIpInterfaceInfo>) -> u64 {
        u64::from(self.route_metric) + u64::from(self.if_metric(iface))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub adapters: Vec<NetAdapterInfo>,
    pub interfaces: Vec<NetIpInterfaceInfo>,
    pub routes: Vec<NetRouteInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HijackReason {
    LowerOrEqualMetric { physical_metric: u64 },
    SoleBlackholeRoute,
}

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
    pub ambiguous: bool,
}

fn j_items<'a>(root: &'a Value, key: &str) -> Result<Vec<&'a Value>, String> {
    match root.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(xs)) => Ok(xs.iter().filter(|v| !v.is_null()).collect()),
        Some(v) => Ok(vec![v]),
    }
}
fn j_str(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}
fn j_opt_str(v: &Value, k: &str) -> Option<String> {
    match v.get(k) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}
fn j_u32(v: &Value, k: &str) -> Option<u32> {
    v.get(k)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}
fn j_bool(v: &Value, k: &str) -> Option<bool> {
    v.get(k).and_then(Value::as_bool)
}
fn j_tok(v: &Value, k: &str) -> Option<String> {
    j_opt_str(v, k).map(|s| s.trim().to_ascii_lowercase())
}

pub fn parse_route_snapshot(json: &str) -> Result<RouteSnapshot, String> {
    let t = json.trim_start_matches('\u{feff}').trim();
    if t.is_empty() {
        return Err("route query returned empty output".into());
    }
    let root: Value = serde_json::from_str(t)
        .map_err(|e| format!("route query JSON could not be parsed: {e}"))?;
    let adapters = j_items(&root, "Adapters")?
        .into_iter()
        .map(|v| NetAdapterInfo {
            interface_index: j_u32(v, "InterfaceIndex").unwrap_or(0),
            name: j_str(v, "Name"),
            interface_description: j_str(v, "InterfaceDescription"),
            status: j_str(v, "Status"),
            virtual_adapter: j_bool(v, "Virtual"),
            hardware_interface: j_bool(v, "HardwareInterface"),
            media_connection_state: match j_tok(v, "MediaConnectionState").as_deref() {
                Some("0" | "unknown") => Some(MediaState::Unknown),
                Some("1" | "connected") => Some(MediaState::Connected),
                Some("2" | "disconnected") => Some(MediaState::Disconnected),
                _ => None,
            },
            interface_guid: v
                .get("InterfaceGuid")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
        .collect();
    let interfaces = j_items(&root, "Interfaces")?
        .into_iter()
        .map(|v| NetIpInterfaceInfo {
            interface_index: j_u32(v, "InterfaceIndex").unwrap_or(0),
            interface_alias: j_str(v, "InterfaceAlias"),
            connection_state: match j_tok(v, "ConnectionState").as_deref() {
                Some("0" | "disconnected") => Some(IpConnectionState::Disconnected),
                Some("1" | "connected") => Some(IpConnectionState::Connected),
                _ => None,
            },
            interface_metric: j_u32(v, "InterfaceMetric"),
        })
        .collect();
    let routes = j_items(&root, "Routes")?
        .into_iter()
        .map(|v| NetRouteInfo {
            destination_prefix: j_str(v, "DestinationPrefix"),
            next_hop: j_str(v, "NextHop"),
            interface_index: j_u32(v, "InterfaceIndex").unwrap_or(0),
            interface_alias: j_str(v, "InterfaceAlias"),
            route_metric: j_u32(v, "RouteMetric").unwrap_or(0),
            interface_metric: j_u32(v, "InterfaceMetric"),
            store: j_opt_str(v, "Store"),
        })
        .collect();
    Ok(RouteSnapshot {
        adapters,
        interfaces,
        routes,
    })
}

pub fn detect_stale_routes(snap: &RouteSnapshot) -> Vec<StaleRouteFinding> {
    let ad: HashMap<u32, &NetAdapterInfo> = snap
        .adapters
        .iter()
        .map(|a| (a.interface_index, a))
        .collect();
    let ifs: HashMap<u32, &NetIpInterfaceInfo> = snap
        .interfaces
        .iter()
        .map(|i| (i.interface_index, i))
        .collect();
    let Some(fb) = snap
        .adapters
        .iter()
        .find(|a| a.is_physical() && a.is_connected(ifs.get(&a.interface_index).copied()))
    else {
        return Vec::new();
    };
    let defs: Vec<&NetRouteInfo> = snap
        .routes
        .iter()
        .filter(|r| {
            r.destination_prefix.trim() == "0.0.0.0/0"
                && !is_loopback(r, ad.get(&r.interface_index).copied())
        })
        .collect();
    let best_phys = defs
        .iter()
        .filter_map(|r| {
            let (a, i) = (
                ad.get(&r.interface_index).copied()?,
                ifs.get(&r.interface_index).copied(),
            );
            (a.is_physical() && a.is_connected(i)).then(|| (r.effective_metric(i), a.name.as_str()))
        })
        .min_by_key(|(m, _)| *m);
    let any_conn = defs.iter().any(|r| {
        ad.get(&r.interface_index)
            .copied()
            .is_some_and(|a| a.is_connected(ifs.get(&r.interface_index).copied()))
    });
    let mut out = Vec::new();
    for r in defs {
        let iface = ifs.get(&r.interface_index).copied();
        let (name, desc, status, guid, amb_ad) = match ad.get(&r.interface_index).copied() {
            Some(a) if a.is_virtual_or_tunnel() && a.is_definitely_disconnected(iface) => (
                if a.name.trim().is_empty() {
                    r.interface_alias.clone()
                } else {
                    a.name.clone()
                },
                a.interface_description.clone(),
                a.status.clone(),
                a.interface_guid.clone(),
                false,
            ),
            None if iface
                .is_some_and(|i| i.connection_state == Some(IpConnectionState::Disconnected)) =>
            {
                (
                    if r.interface_alias.trim().is_empty() {
                        format!("Interface #{}", r.interface_index)
                    } else {
                        r.interface_alias.clone()
                    },
                    "Orphaned interface (not listed in Get-NetAdapter)".into(),
                    "Disconnected".into(),
                    None,
                    true,
                )
            }
            _ => continue,
        };
        let (eff, ifm) = (r.effective_metric(iface), r.if_metric(iface));
        let (reason, phys) = match best_phys {
            Some((pm, pn)) if eff <= pm => (
                HijackReason::LowerOrEqualMetric {
                    physical_metric: pm,
                },
                pn.to_string(),
            ),
            None if !any_conn => (HijackReason::SoleBlackholeRoute, fb.name.clone()),
            _ => continue,
        };
        let hop = r.next_hop.trim();
        let valid_hop = hop
            .parse::<Ipv4Addr>()
            .ok()
            .is_some_and(|ip| !ip.is_loopback());
        out.push(StaleRouteFinding {
            issue_id: route_issue_id(guid.as_deref(), r.interface_index, hop),
            interface_index: r.interface_index,
            adapter_name: name,
            adapter_description: desc,
            adapter_status: status,
            adapter_guid: guid,
            next_hop: hop.into(),
            route_metric: r.route_metric,
            interface_metric: ifm,
            effective_metric: eff,
            physical_adapter_name: phys,
            reason,
            ambiguous: amb_ad || r.interface_index == 0 || !valid_hop,
        });
    }
    out.sort_by(|a, b| a.issue_id.cmp(&b.issue_id));
    out.dedup_by(|a, b| a.issue_id == b.issue_id);
    out
}

pub fn route_issue_id(guid: Option<&str>, idx: u32, hop: &str) -> String {
    let i = guid
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(guid_slug)
        .unwrap_or_else(|| format!("if{idx}"));
    format!(
        "{ISSUE_PREFIX}{i}_{}",
        if hop.is_empty() {
            "none".into()
        } else {
            slug(hop)
        }
    )
}

/// Ignores `ObjectNotFound` in `PersistentStore` and exits `0` so PS 5.1 does not fail on `$?`.
pub(crate) fn remove_route_script(idx: u32, hop: &str) -> String {
    let q = ps_single_quoted(hop);
    format!(
        "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {idx} -NextHop {q} -AddressFamily IPv4 -Confirm:$false -ErrorAction Stop; try {{ Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {idx} -NextHop {q} -AddressFamily IPv4 -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop }} catch {{ if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {{ throw }} }}; exit 0"
    )
}

pub async fn query_route_snapshot(runner: &dyn CommandRunner) -> Result<RouteSnapshot, String> {
    let out = runner
        .query_powershell(ROUTES_QUERY_SCRIPT, Duration::from_secs(20))
        .await?;
    if !out.success {
        return Err(format!(
            "route query failed ({:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    parse_route_snapshot(&out.stdout)
}

pub(crate) async fn scan_routes(runner: &dyn CommandRunner, not_checked: &Unchecked) -> Vec<Issue> {
    match query_route_snapshot(runner).await {
        Ok(s) => detect_stale_routes(&s)
            .into_iter()
            .map(finding_to_issue)
            .collect(),
        Err(_) => {
            not_checked.push(NOT_CHECKED);
            Vec::new()
        }
    }
}

/// Re-queries live state before and after removal so reconnected VPNs are never touched.
pub(crate) async fn fix_stale_route(
    runner: &dyn CommandRunner,
    id: &str,
) -> Result<String, String> {
    if !id.starts_with(ISSUE_PREFIX) {
        return Err(format!("Unknown route issue ID: {id}"));
    }
    let before = query_route_snapshot(runner).await?;
    let Some(f) = detect_stale_routes(&before)
        .into_iter()
        .find(|x| x.issue_id == id)
    else {
        return Ok("The stale default route is no longer present (or its adapter is now connected) - nothing was changed.".into());
    };
    if f.ambiguous {
        return Err(format!(
            "Refusing to remove ambiguous route on '{}' (if {}).",
            f.adapter_name, f.interface_index
        ));
    }
    let out = runner
        .run_powershell(
            &remove_route_script(f.interface_index, &f.next_hop),
            Duration::from_secs(20),
        )
        .await?;
    if !out.success {
        return Err(format!(
            "Remove-NetRoute failed ({:?}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    let after = query_route_snapshot(runner)
        .await
        .map_err(|e| format!("Route read-back failed: {e}"))?;
    if after.routes.iter().any(|r| {
        r.destination_prefix.trim() == "0.0.0.0/0"
            && r.interface_index == f.interface_index
            && r.next_hop.trim().eq_ignore_ascii_case(&f.next_hop)
    }) {
        return Err(format!(
            "Route via {} on '{}' (if {}) is still present.",
            f.next_hop, f.adapter_name, f.interface_index
        ));
    }
    Ok(format!(
        "Removed the stale 0.0.0.0/0 route via {} on '{}' (if {}).",
        f.next_hop, f.adapter_name, f.interface_index
    ))
}

fn finding_to_issue(f: StaleRouteFinding) -> Issue {
    let reason = match f.reason {
        HijackReason::LowerOrEqualMetric { physical_metric } => format!(
            "Effective metric {} <= '{}' ({physical_metric}).",
            f.effective_metric, f.physical_adapter_name
        ),
        HijackReason::SoleBlackholeRoute => format!(
            "Sole default route while '{}' is up.",
            f.physical_adapter_name
        ),
    };
    let desc = if f.adapter_description.is_empty() {
        "(none)"
    } else {
        &f.adapter_description
    };
    let det = format!(
        "DestinationPrefix: 0.0.0.0/0\nNextHop: {}\nInterfaceIndex: {}\nAdapter: {}\nDescription: {desc}\nStatus: {}\nRouteMetric: {}\nInterfaceMetric: {}\nEffectiveMetric: {}\nConnected physical adapter: {}",
        f.next_hop,
        f.interface_index,
        f.adapter_name,
        f.adapter_status,
        f.route_metric,
        f.interface_metric,
        f.effective_metric,
        f.physical_adapter_name
    );
    let (title, body, fix, steps) = if f.ambiguous {
        (
            format!(
                "Stale default route on disconnected interface '{}'",
                f.adapter_name
            ),
            format!(
                "Ambiguous 0.0.0.0/0 route on '{}' may hijack traffic. {reason}",
                f.adapter_name
            ),
            "Inspect and remove manually".into(),
            vec![
                format!("{BY_HAND}Get-NetRoute -DestinationPrefix 0.0.0.0/0"),
                format!(
                    "{BY_HAND}Remove orphaned route for if {}",
                    f.interface_index
                ),
            ],
        )
    } else {
        (
            format!(
                "Stale default route on disconnected VPN/virtual adapter '{}'",
                f.adapter_name
            ),
            format!(
                "Leftover 0.0.0.0/0 route via {} on '{}'. {reason}",
                f.next_hop, f.adapter_name
            ),
            format!("Remove stale 0.0.0.0/0 route on '{}'", f.adapter_name),
            vec![
                format!("Confirm '{}' is disconnected", f.adapter_name),
                format!(
                    "Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex {} -NextHop '{}'",
                    f.interface_index, f.next_hop
                ),
                "Verify removal".into(),
            ],
        )
    };
    let mut i = Issue::new(
        f.issue_id,
        "network",
        title,
        "Network & DNS",
        Severity::Warning,
        RiskScore::High,
        body,
        det,
        fix,
        steps,
    )
    .with_repair_phase(RepairPhase::NetworkAndTime)
    .with_benefit(RepairBenefit::Internet);
    if f.ambiguous {
        i = i.with_advice_only();
    } else {
        i.is_selected = false;
    }
    i
}

fn is_loopback(r: &NetRouteInfo, a: Option<&NetAdapterInfo>) -> bool {
    r.interface_alias.to_ascii_lowercase().contains("loopback")
        || a.is_some_and(|x| {
            x.name.to_ascii_lowercase().contains("loopback")
                || x.interface_description
                    .to_ascii_lowercase()
                    .contains("loopback")
        })
        || r.next_hop
            .trim()
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn looks_virtual(desc: &str, name: &str) -> bool {
    const KWS: &str = "vpn|wireguard|wintun|openvpn|tap-windows|tailscale|nordlynx|mullvad|protonvpn|zerotier|anyconnect|globalprotect|fortinet|fortissl|pulse secure|juniper|sonicwall|wan miniport|tunnel|virtual|hyper-v";
    let c = format!("{desc} {name}").to_ascii_lowercase();
    KWS.split('|').any(|k| c.contains(k))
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
        // Catch ObjectNotFound and rethrow other errors; end with `exit 0` so PS 5.1 ignores `$?`.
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
