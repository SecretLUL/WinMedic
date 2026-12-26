use crate::utils::cmd::{CmdOutput, ps_single_quoted};
use crate::utils::registry::{self, RegKeyValues};
use std::net::IpAddr;

/// Two independent domains so one filtered/blocked domain never triggers a false positive.
pub(super) const DNS_PROBE_NAMES: &[&str] = &["dns.google", "www.microsoft.com"];
pub(super) const TCPIP_INTERFACES_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

pub(super) struct DnsProbe {
    pub(super) resolved: Option<bool>,
    pub(super) detail: String,
}

fn probe_script(name: &str, server: Option<&str>) -> String {
    let srv = server
        .map(|s| format!(" -Server {} -QuickTimeout", ps_single_quoted(s)))
        .unwrap_or_default();
    format!(
        "try {{ Resolve-DnsName -Name {} -Type A_AAAA{srv} -DnsOnly -ErrorAction Stop | ForEach-Object {{ $_.IPAddress }} | Where-Object {{ $_ }} }} catch {{ 'FAILED|' + $_.FullyQualifiedErrorId + '|' + $_.Exception.Message; exit 1 }}",
        ps_single_quoted(name)
    )
}

/// Uses `Resolve-DnsName` instead of localized `nslookup` output.
pub(super) fn dns_probe_script(name: &str) -> String {
    probe_script(name, None)
}

pub(super) fn server_probe_script(server: &str) -> String {
    probe_script("dns.google", Some(server))
}

pub fn dns_probe_resolved(out: &CmdOutput) -> bool {
    out.success
        && out
            .stdout
            .lines()
            .any(|l| l.trim().parse::<IpAddr>().is_ok())
}

pub(super) fn dns_probe_said_no(out: &CmdOutput) -> bool {
    out.stdout.lines().any(|l| l.trim().starts_with("FAILED|"))
}

pub(super) fn dns_probe_failure(out: &CmdOutput) -> String {
    match out
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("FAILED|"))
    {
        Some(rest) => {
            let (id, msg) = rest.split_once('|').unwrap_or((rest, ""));
            format!("{}: {}", id.split(',').next().unwrap_or(id), msg.trim())
        }
        None => format!(
            "no address returned (exit code {:?}) {}",
            out.exit_code,
            out.stderr.lines().next().unwrap_or("").trim()
        )
        .trim_end()
        .to_string(),
    }
}

/// Matches only language-neutral timeout/transport failure IDs; DNS RCODEs prove a live server answered.
pub fn server_timed_out(out: &CmdOutput) -> bool {
    !out.success
        && out.stdout.lines().any(|l| {
            l.trim().strip_prefix("FAILED|").is_some_and(|rest| {
                let id = rest
                    .split_once('|')
                    .map_or(rest, |(id, _)| id)
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim();
                matches!(
                    id,
                    "ERROR_TIMEOUT"
                        | "1460"
                        | "10051"
                        | "WSAENETUNREACH"
                        | "10054"
                        | "WSAECONNRESET"
                        | "10060"
                        | "WSAETIMEDOUT"
                        | "10061"
                        | "WSAECONNREFUSED"
                        | "10064"
                        | "WSAEHOSTDOWN"
                        | "10065"
                        | "WSAEHOSTUNREACH"
                )
            })
        })
}

pub fn static_dns_servers(interfaces: &[RegKeyValues], guid: &str) -> Vec<String> {
    let key = format!(r"{TCPIP_INTERFACES_KEY}\{guid}");
    registry::find(interfaces, &key, "NameServer")
        .map(|v| {
            v.data
                .split([',', ' '])
                .map(str::trim)
                .filter(|s| s.parse::<IpAddr>().is_ok())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn reset_dns_script(guid: &str) -> String {
    format!(
        "Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq {} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction Stop }}",
        ps_single_quoted(guid)
    )
}
