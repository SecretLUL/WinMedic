use crate::utils::cmd::CmdOutput;
use crate::utils::registry::{self, RegKeyValues};

/// Names the resolver check asks for, in order.
///
/// Two of them, from two different operators, because one name failing is not
/// evidence that name resolution is broken — a single domain can be blocked,
/// blackholed by a filtering resolver, or simply have a bad day. The check only
/// reports a failure when *no* probe resolves.
pub(super) const DNS_PROBE_NAMES: &[&str] = &["dns.google", "www.microsoft.com"];

/// Every network interface's TCP/IP settings, one subkey per `InterfaceGuid`.
pub(super) const TCPIP_INTERFACES_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

/// What one resolver probe did.
pub(super) struct DnsProbe {
    /// Whether the name resolved; `None` when the probe did not get to ask.
    pub(super) resolved: Option<bool>,
    pub(super) detail: String,
}

/// Ask the machine's own resolver for `name`: its addresses, one per line, or
/// `FAILED|<error id>|<message>` and exit code 1.
///
/// Addresses and the error id (`DNS_ERROR_RCODE_NAME_ERROR`) read the same in
/// every display language. `nslookup`, which this replaces, labels its answer
/// `Name:` in English and German but `Nom :` in French, so the check reported
/// a dead resolver on every French PC.
pub(super) fn dns_probe_script(name: &str) -> String {
    format!(
        "try {{ Resolve-DnsName -Name {} -Type A_AAAA -DnsOnly -ErrorAction Stop | ForEach-Object {{ $_.IPAddress }} | Where-Object {{ $_ }} }} catch {{ 'FAILED|' + $_.FullyQualifiedErrorId + '|' + $_.Exception.Message; exit 1 }}",
        crate::utils::cmd::ps_single_quoted(name)
    )
}

/// Whether [`dns_probe_script`] returned an address.
pub fn dns_probe_resolved(out: &CmdOutput) -> bool {
    out.success
        && out
            .stdout
            .lines()
            .any(|line| line.trim().parse::<std::net::IpAddr>().is_ok())
}

/// Whether [`dns_probe_script`] printed its `FAILED|` line: the resolver was
/// asked and gave no address.
pub(super) fn dns_probe_said_no(out: &CmdOutput) -> bool {
    out.stdout
        .lines()
        .any(|line| line.trim().starts_with("FAILED|"))
}

/// Why [`dns_probe_script`] returned no address, e.g.
/// `DNS_ERROR_RCODE_NAME_ERROR: The DNS name does not exist`.
pub(super) fn dns_probe_failure(out: &CmdOutput) -> String {
    let failed = out
        .stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("FAILED|"));
    match failed {
        Some(rest) => {
            let (id, message) = rest.split_once('|').unwrap_or((rest, ""));
            let id = id.split(',').next().unwrap_or(id);
            format!("{id}: {}", message.trim())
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

/// Ask the DNS server at `server` itself for `dns.google`, printing what
/// [`dns_probe_script`] prints.
pub(super) fn server_probe_script(server: &str) -> String {
    format!(
        "try {{ Resolve-DnsName -Name 'dns.google' -Type A_AAAA -Server {} -DnsOnly -QuickTimeout -ErrorAction Stop | ForEach-Object {{ $_.IPAddress }} | Where-Object {{ $_ }} }} catch {{ 'FAILED|' + $_.FullyQualifiedErrorId + '|' + $_.Exception.Message; exit 1 }}",
        crate::utils::cmd::ps_single_quoted(server)
    )
}

/// Whether [`server_probe_script`] says nobody answered: `ERROR_TIMEOUT`, the
/// same in every language. Any other error is an answer (a name the server
/// does not know, a refusal), and a probe that did not run says nothing.
pub fn server_timed_out(out: &CmdOutput) -> bool {
    !out.success
        && out.stdout.lines().any(|line| {
            line.trim()
                .strip_prefix("FAILED|")
                .is_some_and(|rest| rest.starts_with("ERROR_TIMEOUT"))
        })
}

/// The DNS servers typed in for the interface `guid` (`NameServer`); empty
/// when it takes them from DHCP (`DhcpNameServer`).
pub fn static_dns_servers(interfaces: &[RegKeyValues], guid: &str) -> Vec<String> {
    let key = format!(r"{TCPIP_INTERFACES_KEY}\{guid}");
    registry::find(interfaces, &key, "NameServer")
        .map(|value| {
            value
                .data
                .split([',', ' '])
                .map(str::trim)
                .filter(|server| server.parse::<std::net::IpAddr>().is_ok())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Hands the DNS servers of the physical adapter with this `InterfaceGuid`
/// back to DHCP.
pub(super) fn reset_dns_script(guid: &str) -> String {
    format!(
        "Get-NetAdapter -Physical | Where-Object InterfaceGuid -eq {} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction Stop }}",
        crate::utils::cmd::ps_single_quoted(guid)
    )
}
