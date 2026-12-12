use crate::modules::network::adapters::guid_slug;
use crate::utils::registry::{self, RegKeyValues};
use std::net::IpAddr;

/// Local Name Resolution Policy Table (NRPT) rules applied by the Windows DNS
/// Client service (`Dnscache`). VPN clients (WireGuard, Mullvad, ProtonVPN,
/// NordVPN, OpenVPN) and `Add-DnsClientNrptRule` write one subkey per rule here.
pub(super) const NRPT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// `DNS_CONFIG_FLAG_DIRECTACCESS` bit in an NRPT rule's `ConfigOptions` DWORD.
const FLAG_DIRECTACCESS: u32 = 0x02;

/// `DNS_CONFIG_FLAG_GENERIC_DNS` bit in an NRPT rule's `ConfigOptions` DWORD:
/// Windows routes matching DNS queries exclusively to `GenericDNSServers`.
const FLAG_GENERIC_DNS: u32 = 0x08;

/// Classification of the `GenericDNSServers` configured on a catch-all NRPT rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NrptServersKind {
    /// `ConfigOptions` enables generic DNS redirection (`0x08`) while
    /// `GenericDNSServers` is missing, empty, or contains only unspecified
    /// addresses (`0.0.0.0`, `::`) or unparseable text — Windows blackholes
    /// matching DNS queries.
    Blackhole,
    /// Every configured server is a loopback address (`127.0.0.0/8`, `::1`):
    /// a local DNS stub or proxy that answers or not regardless of internet
    /// connectivity.
    Loopback(Vec<String>),
    /// At least one server is a non-loopback IP address (e.g. a VPN tunnel
    /// resolver such as `10.64.0.1`).
    Remote(Vec<String>),
}

/// One NRPT policy subkey directly under [`NRPT_KEY`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrptRule {
    /// Direct child subkey name under `DnsPolicyConfig` (typically `{GUID}`).
    pub subkey_name: String,
    /// Target DNS namespaces from `Name` (`.` is the catch-all namespace).
    pub namespaces: Vec<String>,
    /// `ConfigOptions` bitmask (`0` when absent).
    pub config_options: u32,
    /// Raw `GenericDNSServers` string value, if present.
    pub raw_generic_dns_servers: Option<String>,
    /// Parsed IP addresses from `GenericDNSServers`.
    pub generic_dns_servers: Vec<String>,
    /// Optional human-readable comment or display name stored on the rule.
    pub comment: Option<String>,
}

impl NrptRule {
    /// Whether this rule applies to all DNS queries on the machine (`.` root
    /// namespace). Domain-specific rules such as `.corp.internal` are never
    /// catch-all and are left alone to preserve corporate split-DNS.
    pub fn is_catch_all(&self) -> bool {
        self.namespaces.iter().any(|ns| ns == ".")
    }

    /// Whether this rule is managed for DirectAccess (`ConfigOptions & 0x02`).
    pub fn is_direct_access(&self) -> bool {
        (self.config_options & FLAG_DIRECTACCESS) != 0
    }

    /// Whether `ConfigOptions` activates `GenericDNSServers` (`0x08`).
    pub fn uses_generic_dns(&self) -> bool {
        (self.config_options & FLAG_GENERIC_DNS) != 0
    }

    /// Classify this rule's `GenericDNSServers` when it is an active catch-all
    /// generic-DNS rule (and not a DirectAccess rule). Returns `None` for
    /// domain-specific, DNSSEC-only, DirectAccess, or inactive rules.
    pub fn catch_all_generic_dns(&self) -> Option<NrptServersKind> {
        if !self.is_catch_all() || self.is_direct_access() || !self.uses_generic_dns() {
            return None;
        }
        let parsed: Vec<(String, IpAddr)> = self
            .generic_dns_servers
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| (s.clone(), ip)))
            .collect();
        if parsed.is_empty() || parsed.iter().all(|(_, ip)| ip.is_unspecified()) {
            return Some(NrptServersKind::Blackhole);
        }
        let non_unspecified: Vec<(String, IpAddr)> = parsed
            .into_iter()
            .filter(|(_, ip)| !ip.is_unspecified())
            .collect();
        if non_unspecified.iter().all(|(_, ip)| ip.is_loopback()) {
            Some(NrptServersKind::Loopback(
                non_unspecified.into_iter().map(|(s, _)| s).collect(),
            ))
        } else {
            Some(NrptServersKind::Remote(
                non_unspecified.into_iter().map(|(s, _)| s).collect(),
            ))
        }
    }

    /// Full registry key path (`HKLM\...\DnsPolicyConfig\<subkey>`).
    pub(super) fn registry_path(&self) -> String {
        format!(r"{NRPT_KEY}\{}", self.subkey_name)
    }
}

/// Whether `name` is safe to pass as a direct child subkey of [`NRPT_KEY`] to
/// `reg delete` / `reg export` (never empty, never traversal or nested path).
pub(super) fn is_safe_subkey_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('\\')
        && !name.contains('/')
        && !name.contains('\0')
}

/// Parse all direct child NRPT rule subkeys from a recursive `reg query` of
/// [`NRPT_KEY`].
pub fn parse_nrpt_rules(keys: &[RegKeyValues]) -> Vec<NrptRule> {
    let prefix = format!(r"{}\", registry::expand_hive(NRPT_KEY));
    let mut rules = Vec::new();
    for entry in keys {
        let expanded = registry::expand_hive(&entry.key);
        let Some(subkey) = strip_prefix_ignore_ascii_case(&expanded, &prefix) else {
            continue;
        };
        if !is_safe_subkey_name(subkey) {
            continue;
        }
        let namespaces = entry
            .value("Name")
            .map(|v| parse_multi_sz(&v.data))
            .unwrap_or_default();
        let config_options = entry
            .value("ConfigOptions")
            .and_then(|v| v.number())
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let raw_generic_dns_servers = entry
            .value("GenericDNSServers")
            .map(|v| v.data.trim().to_string());
        let generic_dns_servers = raw_generic_dns_servers
            .as_deref()
            .map(parse_server_list)
            .unwrap_or_default();
        let comment = entry
            .value("Comment")
            .or_else(|| entry.value("DisplayName"))
            .map(|v| v.data.trim().to_string())
            .filter(|s| !s.is_empty());

        rules.push(NrptRule {
            subkey_name: subkey.to_string(),
            namespaces,
            config_options,
            raw_generic_dns_servers,
            generic_dns_servers,
            comment,
        });
    }
    rules.sort_by(|a, b| {
        a.subkey_name
            .to_ascii_lowercase()
            .cmp(&b.subkey_name.to_ascii_lowercase())
    });
    rules
}

/// Stable issue ID for a broken NRPT rule subkey.
pub(super) fn nrpt_issue_id(rule: &NrptRule) -> String {
    format!("net_nrpt_dead_{}", guid_slug(&rule.subkey_name))
}

/// Find the NRPT rule corresponding to a `net_nrpt_dead_<slug>` issue ID.
pub(super) fn find_nrpt_rule_for_issue(rules: Vec<NrptRule>, issue_id: &str) -> Option<NrptRule> {
    let token = issue_id.strip_prefix("net_nrpt_dead_")?;
    rules
        .into_iter()
        .find(|r| guid_slug(&r.subkey_name) == token)
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&text[prefix.len()..])
    } else {
        None
    }
}

/// Split `reg query`'s `REG_MULTI_SZ` representation (`a\0b\0`) or plain
/// `REG_SZ` into trimmed non-empty strings.
fn parse_multi_sz(raw: &str) -> Vec<String> {
    raw.split(r"\0")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Split `GenericDNSServers` (`10.64.0.1;10.64.0.2`) into valid IP strings.
fn parse_server_list(raw: &str) -> Vec<String> {
    raw.split([';', ',', ' '])
        .map(str::trim)
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}
