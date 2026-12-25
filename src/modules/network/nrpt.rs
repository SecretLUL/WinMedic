use crate::modules::network::adapters::guid_slug;
use crate::utils::registry::{self, RegKeyValues};
use std::net::IpAddr;

pub(super) const NRPT_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

const FLAG_DIRECTACCESS: u32 = 0x02;
const FLAG_GENERIC_DNS: u32 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NrptServersKind {
    Blackhole,
    Loopback(Vec<String>),
    Remote(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrptRule {
    pub subkey_name: String,
    pub namespaces: Vec<String>,
    pub config_options: u32,
    pub raw_generic_dns_servers: Option<String>,
    pub generic_dns_servers: Vec<String>,
    pub comment: Option<String>,
}

impl NrptRule {
    pub fn is_catch_all(&self) -> bool {
        self.namespaces.iter().any(|ns| ns == ".")
    }
    pub fn is_direct_access(&self) -> bool {
        (self.config_options & FLAG_DIRECTACCESS) != 0
    }
    pub fn uses_generic_dns(&self) -> bool {
        (self.config_options & FLAG_GENERIC_DNS) != 0
    }

    /// Returns `None` for domain-specific split-DNS, DirectAccess, or inactive rules.
    pub fn catch_all_generic_dns(&self) -> Option<NrptServersKind> {
        if !self.is_catch_all() || self.is_direct_access() || !self.uses_generic_dns() {
            return None;
        }
        let valid: Vec<(String, IpAddr)> = self
            .generic_dns_servers
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| (s.clone(), ip)))
            .filter(|(_, ip)| !ip.is_unspecified())
            .collect();
        if valid.is_empty() {
            return Some(NrptServersKind::Blackhole);
        }
        let all_loopback = valid.iter().all(|(_, ip)| ip.is_loopback());
        let servers = valid.into_iter().map(|(s, _)| s).collect();
        Some(if all_loopback {
            NrptServersKind::Loopback(servers)
        } else {
            NrptServersKind::Remote(servers)
        })
    }

    pub(super) fn registry_path(&self) -> String {
        format!(r"{NRPT_KEY}\{}", self.subkey_name)
    }
}

pub(super) fn is_safe_subkey_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['\\', '/', '\0'])
}

pub fn parse_nrpt_rules(keys: &[RegKeyValues]) -> Vec<NrptRule> {
    let prefix = format!(r"{}\", registry::expand_hive(NRPT_KEY));
    let mut rules: Vec<NrptRule> = keys
        .iter()
        .filter_map(|entry| {
            let expanded = registry::expand_hive(&entry.key);
            let subkey = expanded
                .get(..prefix.len())
                .filter(|p| p.eq_ignore_ascii_case(&prefix))
                .map(|_| &expanded[prefix.len()..])?;
            if !is_safe_subkey_name(subkey) {
                return None;
            }
            let raw_generic_dns_servers = entry
                .value("GenericDNSServers")
                .map(|v| v.data.trim().to_string());
            let generic_dns_servers = raw_generic_dns_servers
                .as_deref()
                .map(|r| {
                    r.split([';', ',', ' '])
                        .map(str::trim)
                        .filter(|s| s.parse::<IpAddr>().is_ok())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            Some(NrptRule {
                subkey_name: subkey.to_string(),
                namespaces: entry
                    .value("Name")
                    .map(|v| {
                        v.data
                            .split(r"\0")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                config_options: entry
                    .value("ConfigOptions")
                    .and_then(|v| v.number())
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0),
                raw_generic_dns_servers,
                generic_dns_servers,
                comment: entry
                    .value("Comment")
                    .or_else(|| entry.value("DisplayName"))
                    .map(|v| v.data.trim().to_string())
                    .filter(|s| !s.is_empty()),
            })
        })
        .collect();
    rules.sort_by(|a, b| {
        a.subkey_name
            .to_ascii_lowercase()
            .cmp(&b.subkey_name.to_ascii_lowercase())
    });
    rules
}

pub(super) fn nrpt_issue_id(rule: &NrptRule) -> String {
    format!("net_nrpt_dead_{}", guid_slug(&rule.subkey_name))
}

pub(super) fn find_nrpt_rule_for_issue(rules: Vec<NrptRule>, issue_id: &str) -> Option<NrptRule> {
    let token = issue_id.strip_prefix("net_nrpt_dead_")?;
    rules
        .into_iter()
        .find(|r| guid_slug(&r.subkey_name) == token)
}
