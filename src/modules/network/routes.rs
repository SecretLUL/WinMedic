//! Default IPv4 route hygiene check and opt-in cleanup for stale VPN/virtual `0.0.0.0/0` routes.

use crate::engine::issue::{BY_HAND, Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::Unchecked;
use crate::modules::network::adapters::{guid_slug, slug};
use crate::utils::cmd::{CommandRunner, parse_ps_json, ps_single_quoted, ps_vec_or_one};
use serde::Deserialize;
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

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StrOrU64 {
    Str(String),
    U64(u64),
    Other(serde::de::IgnoredAny),
}

impl StrOrU64 {
    fn into_string(self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s),
            Self::U64(n) => Some(n.to_string()),
            Self::Other(_) => None,
        }
    }

    fn lower_token(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.trim().to_ascii_lowercase()),
            Self::U64(n) => Some(n.to_string()),
            Self::Other(_) => None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct RawRouteSnapshot {
    #[serde(deserialize_with = "ps_vec_or_one")]
    adapters: Vec<Option<RawAdapter>>,
    #[serde(deserialize_with = "ps_vec_or_one")]
    interfaces: Vec<Option<RawInterface>>,
    #[serde(deserialize_with = "ps_vec_or_one")]
    routes: Vec<Option<RawRoute>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct RawAdapter {
    interface_index: Option<u32>,
    name: Option<String>,
    interface_description: Option<String>,
    status: Option<String>,
    #[serde(rename = "Virtual")]
    virtual_adapter: Option<bool>,
    hardware_interface: Option<bool>,
    media_connection_state: Option<StrOrU64>,
    interface_guid: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct RawInterface {
    interface_index: Option<u32>,
    interface_alias: Option<String>,
    connection_state: Option<StrOrU64>,
    interface_metric: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct RawRoute {
    destination_prefix: Option<String>,
    next_hop: Option<String>,
    interface_index: Option<u32>,
    interface_alias: Option<String>,
    route_metric: Option<u32>,
    interface_metric: Option<u32>,
    store: Option<StrOrU64>,
}

pub fn parse_route_snapshot(json: &str) -> Result<RouteSnapshot, String> {
    let raw: RawRouteSnapshot = parse_ps_json(json)?;
    let adapters = raw
        .adapters
        .into_iter()
        .flatten()
        .map(|a| NetAdapterInfo {
            interface_index: a.interface_index.unwrap_or(0),
            name: a.name.unwrap_or_default(),
            interface_description: a.interface_description.unwrap_or_default(),
            status: a.status.unwrap_or_default(),
            virtual_adapter: a.virtual_adapter,
            hardware_interface: a.hardware_interface,
            media_connection_state: match a
                .media_connection_state
                .as_ref()
                .and_then(StrOrU64::lower_token)
                .as_deref()
            {
                Some("0" | "unknown") => Some(MediaState::Unknown),
                Some("1" | "connected") => Some(MediaState::Connected),
                Some("2" | "disconnected") => Some(MediaState::Disconnected),
                _ => None,
            },
            interface_guid: a.interface_guid,
        })
        .collect();
    let interfaces = raw
        .interfaces
        .into_iter()
        .flatten()
        .map(|i| NetIpInterfaceInfo {
            interface_index: i.interface_index.unwrap_or(0),
            interface_alias: i.interface_alias.unwrap_or_default(),
            connection_state: match i
                .connection_state
                .as_ref()
                .and_then(StrOrU64::lower_token)
                .as_deref()
            {
                Some("0" | "disconnected") => Some(IpConnectionState::Disconnected),
                Some("1" | "connected") => Some(IpConnectionState::Connected),
                _ => None,
            },
            interface_metric: i.interface_metric,
        })
        .collect();
    let routes = raw
        .routes
        .into_iter()
        .flatten()
        .map(|r| NetRouteInfo {
            destination_prefix: r.destination_prefix.unwrap_or_default(),
            next_hop: r.next_hop.unwrap_or_default(),
            interface_index: r.interface_index.unwrap_or(0),
            interface_alias: r.interface_alias.unwrap_or_default(),
            route_metric: r.route_metric.unwrap_or(0),
            interface_metric: r.interface_metric,
            store: r.store.and_then(StrOrU64::into_string),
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
            out.error_detail()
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
            out.error_detail()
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
    .with_fix_kind("net_stale_route")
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

    const REAL_ROUTES: &[u8] =
        include_bytes!("../../../tests/fixtures/console/powershell_routes_snapshot.bin");

    const STALE_VPN: &str = r#"{
        "Adapters": [
            {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
            {"InterfaceIndex":22,"Name":"OldVPN","InterfaceDescription":"TAP","Status":"Disconnected","Virtual":true,"HardwareInterface":false,"MediaConnectionState":2,"InterfaceGuid":"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"}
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

    const HEALTHY: &str = r#"{
        "Adapters": {"InterfaceIndex":16,"Name":"Ethernet","InterfaceDescription":"Realtek","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1,"InterfaceGuid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}"},
        "Interfaces": {"InterfaceIndex":16,"InterfaceAlias":"Ethernet","ConnectionState":1,"InterfaceMetric":20},
        "Routes": {"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.178.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":20}
    }"#;

    #[test]
    fn real_fixture_and_detection_cases() {
        let decoded = decode_output_in(REAL_ROUTES, CodePage::of("powershell"));
        let real = parse_route_snapshot(&decoded).unwrap();
        assert!(!real.adapters.is_empty() && real.routes.iter().all(|r| r.store.is_some()));
        assert!(detect_stale_routes(&real).is_empty());

        // Healthy / active VPN / high metric / conflicting IP interface / offline -> none
        for json in [
            HEALTHY.into(),
            STALE_VPN.replace(r#""Status":"Disconnected""#, r#""Status":"Up""#),
            STALE_VPN.replace(
                r#""RouteMetric":0,"InterfaceMetric":5"#,
                r#""RouteMetric":9256,"InterfaceMetric":1"#,
            ),
            STALE_VPN.replace(r#""ConnectionState":0"#, r#""ConnectionState":1"#),
            STALE_VPN.replace(r#""Status":"Up""#, r#""Status":"Disconnected""#),
        ] {
            assert!(detect_stale_routes(&parse_route_snapshot(&json).unwrap()).is_empty());
        }

        let stale = detect_stale_routes(&parse_route_snapshot(STALE_VPN).unwrap());
        assert_eq!(stale.len(), 1);
        assert_eq!(
            stale[0].reason,
            HijackReason::LowerOrEqualMetric {
                physical_metric: 25
            }
        );
        assert!(!stale[0].ambiguous);

        let bh = STALE_VPN.replace(r#"{"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Ethernet","RouteMetric":0,"InterfaceMetric":25},"#, "");
        assert_eq!(
            detect_stale_routes(&parse_route_snapshot(&bh).unwrap())[0].reason,
            HijackReason::SoleBlackholeRoute
        );

        // Null CIM properties + orphaned interface -> advice-only, no NOT_CHECKED
        let orphan = r#"{
            "Adapters": [{"InterfaceIndex":16,"Name":"Eth","InterfaceDescription":"R","Status":"Up","Virtual":false,"HardwareInterface":true,"MediaConnectionState":1}],
            "Interfaces": [{"InterfaceIndex":16,"InterfaceAlias":"Eth","ConnectionState":1,"InterfaceMetric":25},{"InterfaceIndex":99,"InterfaceAlias":null,"ConnectionState":0,"InterfaceMetric":null}],
            "Routes": [{"DestinationPrefix":"0.0.0.0/0","NextHop":"192.168.1.1","InterfaceIndex":16,"InterfaceAlias":"Eth","RouteMetric":0,"InterfaceMetric":25},{"DestinationPrefix":"0.0.0.0/0","NextHop":"10.99.0.1","InterfaceIndex":99,"InterfaceAlias":null,"RouteMetric":null,"InterfaceMetric":null,"Store":null}]
        }"#;
        let f = detect_stale_routes(&parse_route_snapshot(orphan).unwrap())
            .pop()
            .unwrap();
        assert!(f.ambiguous && f.adapter_name == "Interface #99");
        let issue = finding_to_issue(f);
        assert!(issue.advice_only && !issue.is_selected);
    }

    #[tokio::test]
    async fn scan_and_fix_contracts() {
        let m = MockCommandRunner::new();
        m.add_response("Get-NetRoute", CmdOutput::ok(STALE_VPN));
        let u = Unchecked::default();
        let issues = scan_routes(&m, &u).await;
        assert_eq!(issues.len(), 1);
        assert_eq!(
            (
                issues[0].risk_score,
                issues[0].is_selected,
                issues[0].effective_repair_phase()
            ),
            (RiskScore::High, false, RepairPhase::NetworkAndTime)
        );
        assert!(u.notes().is_empty());

        for bad in [CmdOutput::failed(1, "CIM"), CmdOutput::ok("not json")] {
            let mb = MockCommandRunner::new();
            mb.add_response("Get-NetRoute", bad);
            let ub = Unchecked::default();
            assert!(scan_routes(&mb, &ub).await.is_empty());
            assert_eq!(ub.notes(), [NOT_CHECKED]);
        }

        let id = route_issue_id(
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"),
            22,
            "10.8.0.1",
        );
        // Happy path + readback
        let ok_m = MockCommandRunner::new();
        ok_m.add_response("Get-NetRoute", CmdOutput::ok(STALE_VPN));
        ok_m.add_response("Remove-NetRoute", CmdOutput::ok(""));
        ok_m.add_response_after("Remove-NetRoute", "Get-NetRoute", CmdOutput::ok(HEALTHY));
        assert!(fix_stale_route(&ok_m, &id).await.is_ok());
        assert!(
            ok_m.executed()
                .iter()
                .any(|c| c.contains("Remove-NetRoute") && c.contains("-NextHop '10.8.0.1'"))
        );

        // Reconnected VPN -> skip without modifying
        let recon = MockCommandRunner::new();
        recon.add_response(
            "Get-NetRoute",
            CmdOutput::ok(STALE_VPN.replace(r#""Status":"Disconnected""#, r#""Status":"Up""#)),
        );
        assert!(fix_stale_route(&recon, &id).await.is_ok());
        assert!(
            !recon
                .executed()
                .iter()
                .any(|c| c.contains("Remove-NetRoute"))
        );

        // Route persists or ActiveStore fails -> error
        let stay = MockCommandRunner::new();
        stay.add_response("Get-NetRoute", CmdOutput::ok(STALE_VPN));
        stay.add_response("Remove-NetRoute", CmdOutput::ok(""));
        assert!(fix_stale_route(&stay, &id).await.is_err());

        let fail = MockCommandRunner::new();
        fail.add_response("Get-NetRoute", CmdOutput::ok(STALE_VPN));
        fail.add_response("Remove-NetRoute", CmdOutput::failed(1, "Access is denied."));
        assert!(fix_stale_route(&fail, &id).await.is_err());

        let script = remove_route_script(22, "10.8.0.1");
        assert!(script.contains("ObjectNotFound") && script.ends_with("exit 0"));
        assert!(!script.contains("-ErrorAction SilentlyContinue"));
    }
}
