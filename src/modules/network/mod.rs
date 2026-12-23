mod adapters;
pub mod capi2;
mod dns;
mod ncsi;
mod nrpt;
mod proxy;
pub mod routes;
pub mod tcp_tuning;
mod winsock;

#[cfg(test)]
mod tests;

pub use adapters::{AdapterIpv4, PhysicalAdapter, parse_adapters, parse_physical_adapters};
pub use dns::{dns_probe_resolved, server_timed_out, static_dns_servers};
pub use ncsi::ncsi_probing_disabled;
pub use nrpt::{NrptRule, NrptServersKind, parse_nrpt_rules};
pub use proxy::{
    ProxyProbe, WinHttpProxy, pac_url_endpoint, pac_url_is_on_this_pc, proxy_endpoints,
    proxy_is_on_this_pc, winhttp_proxy,
};
pub use winsock::{WinsockProvider, provider_is_missing, winsock_catalog_providers};

use adapters::{
    ADAPTERS_SCRIPT, adapter_off_issue_id, dead_dns_issue_id, enable_adapter_script,
    find_adapter_for_issue, no_dhcp_issue_id,
};
use dns::{
    DNS_PROBE_NAMES, DnsProbe, TCPIP_INTERFACES_KEY, dns_probe_failure, dns_probe_said_no,
    dns_probe_script, reset_dns_script, server_probe_script,
};
use ncsi::{NCSI_ACTIVE_PROBING_VALUE, NCSI_INTERNET_KEY};
use nrpt::{NRPT_KEY, find_nrpt_rule_for_issue, is_safe_subkey_name, nrpt_issue_id};
use proxy::{
    INTERNET_SETTINGS_KEY, UserInternetSettings, WINHTTP_KEY, parse_user_internet_settings,
    real_proxy_probe,
};
use winsock::WINSOCK_CATALOG;

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, is_timeout};
use crate::utils::registry::{
    self, BackupSpec, RegData, RegKeyValues, RegValue, RegView, RegistryError, RegistryStore,
    SafeRegistry, WindowsRegistryStore,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time::sleep;

pub struct NetworkModule {
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    proxy_probe: ProxyProbe,
    /// Where registry backups go.
    backup_dir: PathBuf,
    /// Whether repairs back up touched registry keys before changing them.
    auto_backup_registry: bool,
    /// Whether repairs may stop and restart Windows services (e.g. `cryptsvc` for CAPI2 cache refresh).
    auto_restart_services: bool,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then each was only a step text, gone when the check
// finished. Only what could not be asked is here. A proxy or a DNS server
// that is not judged because nothing at all is reachable is not: the
// finding about the connection says that.
const ADAPTERS_NOT_CHECKED: &str =
    "The network adapters were not checked: Windows did not list them.";
const DNS_SERVERS_NOT_CHECKED: &str =
    "The adapters' DNS servers were not checked: their settings could not be read.";
const NRPT_NOT_CHECKED: &str =
    "DNS policy rules (NRPT) were not checked: their settings could not be read.";
const RESOLVER_NOT_CHECKED: &str =
    "Whether names resolve (DNS) was not checked: the test could not be started.";
const PROXY_NOT_CHECKED: &str = "The proxy was not checked: its settings could not be read.";
const WINHTTP_NOT_CHECKED: &str =
    "The system proxy (WinHTTP) was not checked: its settings could not be read.";
const NCSI_NOT_CHECKED: &str =
    "Windows internet connectivity probing (NCSI) was not checked: its setting could not be read.";
const WINSOCK_NOT_CHECKED: &str = "The Winsock catalog was not checked: it could not be read.";

/// Connectivity baseline captured early in [`NetworkModule::scan`] so
/// adapter, DNS, NRPT, and proxy checks share one consistent view (#272).
struct ConnectivityState {
    resolver: Option<bool>,
    probe_log: Vec<String>,
    dns_healthy: bool,
    ip_reachable: Option<bool>,
    connected: bool,
}

impl ConnectivityState {
    /// With nothing reachable at all, a remote proxy cannot be judged (#272).
    fn is_offline(&self) -> bool {
        self.resolver == Some(false) && self.ip_reachable == Some(false)
    }
}

struct AdapterIssueSpec<'a> {
    id: String,
    title: String,
    description_prefix: &'a str,
    connected_consequence: &'a str,
    offline_consequence: &'a str,
    description_suffix: &'a str,
    details: String,
    recommended_fix: &'a str,
    steps: Vec<String>,
}

struct DeadProxyIssueSpec<'a> {
    id: &'a str,
    title: String,
    description: String,
    details: String,
    on_this_pc: bool,
    backup_key: &'a str,
    fix_with_backup: &'a str,
    fix_without_backup: &'a str,
    action_steps: Vec<String>,
    benefit: RepairBenefit,
}

impl Default for NetworkModule {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkModule {
    pub fn new() -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(runner).with_registry(registry)
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            runner,
            registry,
            proxy_probe: real_proxy_probe(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            auto_backup_registry: true,
            auto_restart_services: true,
            not_checked: Default::default(),
        }
    }

    /// Inject a [`RegistryStore`] (live Win32 adapter or in-memory test adapter).
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.auto_backup_registry)
    }

    /// Control whether registry-editing repairs back up their target key first.
    pub fn backing_up_registry(mut self, enabled: bool) -> Self {
        self.auto_backup_registry = enabled;
        self
    }

    /// Control whether repairs may stop and restart Windows services.
    pub fn restarting_services(mut self, enabled: bool) -> Self {
        self.auto_restart_services = enabled;
        self
    }

    /// For tests: keep registry backups here.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// For tests: decide whether a proxy answers without touching the network.
    pub fn with_proxy_probe(mut self, probe: ProxyProbe) -> Self {
        self.proxy_probe = probe;
        self
    }

    async fn configured_winhttp_proxy(&self) -> Result<Option<WinHttpProxy>, String> {
        let keys = self
            .safe_registry()
            .query_key(WINHTTP_KEY, RegView::Default, false)
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        Ok(registry::find(&keys, WINHTTP_KEY, "WinHttpSettings")
            .and_then(|v| winhttp_proxy(&v.data)))
    }

    /// Both manual proxy (`ProxyEnable`/`ProxyServer`) and automatic setup
    /// script (`AutoConfigURL`) read from [`INTERNET_SETTINGS_KEY`] in one query.
    async fn configured_internet_settings(&self) -> Result<UserInternetSettings, String> {
        let keys = self
            .safe_registry()
            .query_key(INTERNET_SETTINGS_KEY, RegView::Default, false)
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        Ok(parse_user_internet_settings(&keys))
    }

    /// The proxy this user's connections go through (Settings > Network &
    /// internet > Proxy), or `None` when it is switched off.
    async fn configured_user_proxy(&self) -> Result<Option<String>, String> {
        Ok(self.configured_internet_settings().await?.proxy_server)
    }

    /// The automatic proxy configuration script (`AutoConfigURL`), or `None`
    /// when unset or empty.
    async fn configured_autoconfig_url(&self) -> Result<Option<String>, String> {
        Ok(self.configured_internet_settings().await?.auto_config_url)
    }

    /// Probe one `host:port` endpoint via `self.proxy_probe`.
    async fn probe_endpoint(&self, endpoint: &str) -> Result<(), String> {
        let probe = self.proxy_probe.clone();
        let target = endpoint.to_string();
        tokio::task::spawn_blocking(move || probe(&target))
            .await
            .unwrap_or_else(|e| Err(e.to_string()))
    }

    /// Remove `AutoConfigURL` after backing up [`INTERNET_SETTINGS_KEY`], then
    /// read it back to confirm it stayed removed. Leaves `ProxyEnable` and
    /// `ProxyServer` untouched.
    async fn fix_autoconfig_url(&self) -> Result<String, String> {
        let Some(url) = self.configured_autoconfig_url().await? else {
            return Ok("No automatic proxy script (AutoConfigURL) is configured.".to_string());
        };
        let safe = self.safe_registry();
        safe.delete_value_verified(
            INTERNET_SETTINGS_KEY,
            "AutoConfigURL",
            RegView::Default,
            Some(BackupSpec::key(
                INTERNET_SETTINGS_KEY,
                RegView::Default,
                format!("Before removing the automatic proxy script '{url}'"),
            )),
        )
        .await
        .map_err(|e| match e {
            RegistryError::StillPresent { .. } => format!(
                "AutoConfigURL is still set to '{url}' after removal. A group policy or the program that set it is putting it back."
            ),
            other => other.to_string(),
        })?;
        Ok(format!(
            "The automatic proxy script (AutoConfigURL) '{url}' was removed. To restore it, re-enter it under Settings > Network & internet > Proxy > Use setup script."
        ))
    }

    /// All local NRPT rules under [`NRPT_KEY`]; empty when the key is absent.
    async fn nrpt_rules(&self) -> Result<Vec<NrptRule>, String> {
        let keys = self
            .safe_registry()
            .query_key(NRPT_KEY, RegView::Default, true)
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        Ok(parse_nrpt_rules(&keys))
    }

    /// Probe every DNS server in `servers`; returns `Some(log)` only when
    /// every server is unreachable (`ERROR_TIMEOUT`, `10054` `WSAECONNRESET`,
    /// `10061` `WSAECONNREFUSED`, etc.).
    async fn dns_servers_all_dead(&self, servers: &[String]) -> Option<Vec<String>> {
        if servers.is_empty() {
            return None;
        }
        let mut log = Vec::new();
        for server in servers {
            match self
                .runner
                .run_powershell(&server_probe_script(server), Duration::from_secs(20))
                .await
            {
                Ok(out) if server_timed_out(&out) => {
                    log.push(format!("{server}: {}", dns_probe_failure(&out)))
                }
                _ => return None,
            }
        }
        Some(log)
    }

    /// Remove a blocking/orphaned catch-all NRPT rule subkey after backing it
    /// up, flush the DNS cache, and read back [`NRPT_KEY`] to verify removal.
    async fn fix_nrpt_rule(&self, issue_id: &str) -> Result<String, String> {
        let rules = self.nrpt_rules().await?;
        let Some(rule) = find_nrpt_rule_for_issue(rules, issue_id) else {
            return Ok("The DNS policy (NRPT) rule is already removed.".to_string());
        };
        let Some(kind) = rule.catch_all_generic_dns() else {
            return Ok(format!(
                "The NRPT rule '{}' is no longer a catch-all generic DNS rule - nothing was changed.",
                rule.subkey_name
            ));
        };
        // If the rule names concrete DNS servers (not an explicit blackhole)
        // and the resolver now works (e.g. the user reconnected their VPN
        // between scan and repair), leave the working configuration alone.
        if !matches!(kind, NrptServersKind::Blackhole) && self.resolver_works().await.0 {
            return Ok(format!(
                "Names resolve with the NRPT rule '{}' ({}) - nothing was changed.",
                rule.subkey_name,
                rule.generic_dns_servers.join(", ")
            ));
        }
        if !is_safe_subkey_name(&rule.subkey_name) {
            return Err(format!(
                "Refusing to remove NRPT rule with unsafe subkey name '{}'.",
                rule.subkey_name
            ));
        }
        let key = rule.registry_path();
        self.safe_registry()
            .delete_key_verified(
                &key,
                RegView::Default,
                Some(BackupSpec::key(
                    &key,
                    RegView::Default,
                    format!(
                        "Before removing the blocking NRPT DNS policy rule '{}'",
                        rule.subkey_name
                    ),
                )),
            )
            .await
            .map_err(|e| match e {
                RegistryError::StillPresent { .. } => format!(
                    "The NRPT rule '{}' is still present after removal. A VPN client or group policy is putting it back.",
                    rule.subkey_name
                ),
                other => other.to_string(),
            })?;
        // Best-effort DNS cache flush so Dnscache drops cached negative lookups.
        let _ = self
            .runner
            .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
            .await;

        let after = self.nrpt_rules().await?;
        if after
            .iter()
            .any(|r| r.subkey_name.eq_ignore_ascii_case(&rule.subkey_name))
        {
            return Err(format!(
                "The NRPT rule '{}' is still present after removal. A VPN client or group policy is putting it back.",
                rule.subkey_name
            ));
        }
        let backup_note = if self.auto_backup_registry {
            " A registry backup was saved beforehand."
        } else {
            ""
        };
        Ok(format!(
            "Removed the blocking NRPT DNS policy rule '{}' and flushed the DNS cache.{backup_note}",
            rule.subkey_name
        ))
    }

    /// Read `EnableActiveProbing` under [`NCSI_INTERNET_KEY`].
    async fn configured_ncsi_probing(&self) -> Result<Option<RegValue>, String> {
        self.safe_registry()
            .read_value(
                NCSI_INTERNET_KEY,
                NCSI_ACTIVE_PROBING_VALUE,
                RegView::Default,
            )
            .await
            .map_err(|e| e.to_string())
    }

    /// Re-enable NCSI active internet probing (`EnableActiveProbing = 1`)
    /// after backing up the value, then read it back.
    async fn fix_ncsi_probing(&self) -> Result<String, String> {
        let current = self.configured_ncsi_probing().await?;
        if !ncsi_probing_disabled(current.as_ref()) {
            return Ok(
                "Windows internet connectivity probing (NCSI) is already enabled.".to_string(),
            );
        }
        self.safe_registry()
            .set_value_verified(
                NCSI_INTERNET_KEY,
                NCSI_ACTIVE_PROBING_VALUE,
                &RegData::Dword(1),
                RegView::Default,
                Some(BackupSpec::value(
                    NCSI_INTERNET_KEY,
                    NCSI_ACTIVE_PROBING_VALUE,
                    RegView::Default,
                    "Before re-enabling NCSI active internet probing (EnableActiveProbing = 1)",
                )),
            )
            .await
            .map_err(|e| match e {
                RegistryError::VerifyMismatch { .. } => {
                    "EnableActiveProbing did not stay set to 1 after the change. A group policy or privacy tool is reverting it."
                        .to_string()
                }
                other => other.to_string(),
            })?;
        Ok(
            "Windows internet connectivity probing (NCSI) is enabled again (EnableActiveProbing = 1). The taskbar status and Store, Office, or OneDrive connectivity update on the next network check or after reconnecting."
                .to_string(),
        )
    }

    /// Switch the user's proxy off, then read the setting back. The proxy's
    /// address stays where it is, so switching it on again restores it.
    async fn fix_user_proxy(&self) -> Result<String, String> {
        let Some(server) = self.configured_user_proxy().await? else {
            return Ok("The proxy is already switched off.".to_string());
        };
        self.safe_registry()
            .set_value_verified(
                INTERNET_SETTINGS_KEY,
                "ProxyEnable",
                &RegData::Dword(0),
                RegView::Default,
                Some(BackupSpec::key(
                    INTERNET_SETTINGS_KEY,
                    RegView::Default,
                    format!("Before switching off the user proxy '{server}'"),
                )),
            )
            .await
            .map_err(|e| match e {
                RegistryError::VerifyMismatch { .. } => format!(
                    "The proxy {server} is still switched on after the change. A group policy or the program that set it is putting it back."
                ),
                other => other.to_string(),
            })?;
        Ok(format!(
            "The proxy {server} is switched off. Its address is kept: to use it again, switch on 'Use a proxy server' under Settings > Network & internet > Proxy."
        ))
    }

    /// `Ok(())` as soon as one endpoint of `server` answers, otherwise what
    /// each one did. A list that names no endpoint cannot be judged and counts
    /// as answering.
    async fn proxy_answers(&self, server: &str) -> Result<(), Vec<String>> {
        let mut log = Vec::new();
        for endpoint in proxy_endpoints(server) {
            match self.probe_endpoint(&endpoint).await {
                Ok(()) => return Ok(()),
                Err(why) => log.push(format!("{endpoint}: {why}")),
            }
        }
        if log.is_empty() { Ok(()) } else { Err(log) }
    }

    /// Switch WinHTTP back to a direct connection, after backing up
    /// [`WINHTTP_KEY`] when enabled, then read the value back.
    async fn fix_winhttp_proxy(&self) -> Result<String, String> {
        let Some(before) = self.configured_winhttp_proxy().await? else {
            return Ok("WinHTTP already connects directly.".to_string());
        };
        let backups = [BackupSpec::key(
            WINHTTP_KEY,
            RegView::Default,
            format!("Before resetting the WinHTTP proxy '{}'", before.server),
        )];
        let (_, out) = self
            .safe_registry()
            .run_with_backups(&backups, || async {
                self.runner
                    .run(
                        "netsh.exe",
                        &["winhttp", "reset", "proxy"],
                        Duration::from_secs(15),
                    )
                    .await
            })
            .await
            .map_err(|e| e.to_string())?;
        if !out.success {
            // Without elevation: "Error writing proxy settings. (5)".
            let said = [out.stdout.trim(), out.stderr.trim()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(format!(
                "netsh winhttp reset proxy failed (exit code {:?}): {said}",
                out.exit_code
            ));
        }
        match self.configured_winhttp_proxy().await? {
            None => Ok(format!(
                "WinHTTP connects directly again. It pointed at {}; `{}` puts that back.",
                before.server,
                before.restore_command()
            )),
            Some(still) => Err(format!(
                "netsh winhttp reset proxy ran (exit code {:?}) but WinHTTP still points at {}. A group policy, or the software that set the proxy, is putting it back.",
                out.exit_code, still.server
            )),
        }
    }

    async fn physical_adapters(&self) -> Result<Vec<PhysicalAdapter>, String> {
        let out = self
            .runner
            .query_powershell(ADAPTERS_SCRIPT, Duration::from_secs(20))
            .await?;
        if !out.success {
            return Err(format!(
                "the adapter query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        Ok(parse_physical_adapters(&out.stdout))
    }

    async fn tcpip_interfaces(&self) -> Result<Vec<RegKeyValues>, String> {
        Ok(self
            .safe_registry()
            .query_key(TCPIP_INTERFACES_KEY, RegView::Default, true)
            .await
            .map_err(|e| e.to_string())?
            .unwrap_or_default())
    }

    /// The DNS servers typed in for `adapter` and what each probe said, when
    /// none of them answers. `None` when it has none, one answers, or one
    /// could not be asked.
    async fn dead_static_dns(
        &self,
        adapter: &PhysicalAdapter,
        interfaces: &[RegKeyValues],
    ) -> Option<(Vec<String>, Vec<String>)> {
        let servers = static_dns_servers(interfaces, &adapter.guid);
        let log = self.dns_servers_all_dead(&servers).await?;
        Some((servers, log))
    }

    /// Whether 1.1.1.1 answers a ping: the internet is reachable by address.
    async fn ip_reachable(&self) -> bool {
        self.runner
            .run(
                "ping.exe",
                &["-n", "1", "-w", "1500", "1.1.1.1"],
                Duration::from_secs(4),
            )
            .await
            .is_ok_and(|out| out.stdout.contains("TTL="))
    }

    /// Back up the adapter's TCP/IP key (when enabled), hand its DNS servers
    /// back to DHCP, then read the key back and ask the resolver.
    async fn fix_dead_dns(&self, issue_id: &str) -> Result<String, String> {
        let interfaces = self.tcpip_interfaces().await?;
        let Some(adapter) = find_adapter_for_issue(
            self.physical_adapters().await?,
            issue_id,
            "net_static_dns_dead_",
            |a| !static_dns_servers(&interfaces, &a.guid).is_empty(),
        ) else {
            return Ok("The adapter is no longer there - nothing to change.".to_string());
        };
        if !adapter.dhcp {
            return Err(format!(
                "'{}' uses a static IP address (DHCP is disabled), so automatic DNS cannot obtain servers from a router. Nothing was changed.",
                adapter.name
            ));
        }
        let servers = static_dns_servers(&interfaces, &adapter.guid);
        if servers.is_empty() {
            return Ok(format!(
                "'{}' already takes its DNS servers from the router.",
                adapter.name
            ));
        }
        // The finding may be older than the state it described, or come from
        // a scan that asked the servers while names resolved.
        if self.resolver_works().await.0 {
            return Ok(format!(
                "Names resolve with the DNS servers of '{}' ({}) - nothing was changed.",
                adapter.name,
                servers.join(", ")
            ));
        }
        let safe = self.safe_registry();
        let mut backups = vec![BackupSpec::key(
            format!(r"{TCPIP_INTERFACES_KEY}\{}", adapter.guid),
            RegView::Default,
            format!("Before resetting the DNS servers of '{}'", adapter.name),
        )];
        // `Set-DnsClientServerAddress -ResetServerAddresses` resets both
        // IPv4 and IPv6 DNS servers on the interface; back up Tcpip6 too
        // when it has static servers so rollback preserves IPv6 DNS entries.
        let key6 = format!(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{}",
            adapter.guid
        );
        if self.auto_backup_registry
            && let Ok(Some(keys)) = safe.query_key(&key6, RegView::Default, false).await
            && keys.iter().any(|k| {
                k.key.to_ascii_lowercase().contains("tcpip6")
                    && k.value("NameServer")
                        .is_some_and(|v| !v.data.trim().is_empty())
            })
        {
            backups.push(BackupSpec::key(
                key6,
                RegView::Default,
                format!(
                    "Before resetting the IPv6 DNS servers of '{}'",
                    adapter.name
                ),
            ));
        }

        let (_, out) = safe
            .run_with_backups(&backups, || async {
                self.runner
                    .run_powershell(&reset_dns_script(&adapter.guid), Duration::from_secs(30))
                    .await
            })
            .await
            .map_err(|e| e.to_string())?;
        let still = static_dns_servers(&self.tcpip_interfaces().await?, &adapter.guid);
        if !still.is_empty() {
            return Err(format!(
                "'{}' still uses {} (Set-DnsClientServerAddress exit code {:?}): {}",
                adapter.name,
                still.join(", "),
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        let undo = format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses {}",
            adapter.name,
            servers.join(",")
        );
        match self.resolver_works().await {
            (true, _) => Ok(format!(
                "'{}' takes its DNS servers from the router again, and names resolve. It used {}; `{undo}` puts them back.",
                adapter.name,
                servers.join(", ")
            )),
            (false, log) => Err(format!(
                "'{}' takes its DNS servers from the router again (it used {}), but names still do not resolve: {}. Restart the router, or check a VPN.",
                adapter.name,
                servers.join(", "),
                log.join("; ")
            )),
        }
    }

    /// Switch the adapter on, then read its `AdminStatus` back.
    async fn fix_adapter_off(&self, issue_id: &str) -> Result<String, String> {
        let Some(adapter) = find_adapter_for_issue(
            self.physical_adapters().await?,
            issue_id,
            "net_adapter_disabled_",
            PhysicalAdapter::switched_off,
        ) else {
            return Ok("The adapter is no longer there - nothing to switch on.".to_string());
        };
        if !adapter.switched_off() {
            return Ok(format!("'{}' is already switched on.", adapter.name));
        }
        let out = self
            .runner
            .run_powershell(
                &enable_adapter_script(&adapter.guid),
                Duration::from_secs(30),
            )
            .await?;
        let after = self
            .physical_adapters()
            .await?
            .into_iter()
            .find(|a| a.guid.eq_ignore_ascii_case(&adapter.guid));
        match after {
            Some(after) if !after.switched_off() => Ok(format!(
                "'{}' is switched on again. It takes a few seconds to connect; the next scan checks its address and DNS.",
                adapter.name
            )),
            _ => Err(format!(
                "'{}' is still switched off (Enable-NetAdapter exit code {:?}): {}",
                adapter.name,
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            )),
        }
    }

    /// Ask the adapter's DHCP server again, then look at the address it holds.
    ///
    /// `ipconfig /renew` exits with an error when no server answers, but that
    /// message is in the display language; the address afterwards is not.
    async fn fix_no_dhcp(&self, issue_id: &str) -> Result<String, String> {
        let up_adapters: Vec<PhysicalAdapter> = self
            .physical_adapters()
            .await?
            .into_iter()
            .filter(PhysicalAdapter::is_up)
            .collect();
        let Some(adapter) = find_adapter_for_issue(
            up_adapters,
            issue_id,
            "net_no_dhcp_",
            PhysicalAdapter::dhcp_failed,
        ) else {
            return Ok("The adapter is no longer connected - nothing to renew.".to_string());
        };
        if !adapter.dhcp_failed() {
            return Ok(format!(
                "'{}' already holds an address from DHCP ({}).",
                adapter.name,
                adapter.addresses.join(", ")
            ));
        }

        let _ = self
            .runner
            .run(
                "ipconfig.exe",
                &["/renew", &adapter.name],
                Duration::from_secs(90),
            )
            .await;

        match self
            .physical_adapters()
            .await?
            .into_iter()
            .find(|a| a.guid.eq_ignore_ascii_case(&adapter.guid))
        {
            Some(after) if after.has_usable_address() => Ok(format!(
                "'{}' received an address from the DHCP server: {}.",
                after.name,
                after.addresses.join(", ")
            )),
            _ => Err(format!(
                "'{}' asked for an address again, but no DHCP server answered. The fault is outside this PC: restart the router, check the cable or the Wi-Fi connection, and whether the router's DHCP server is switched on.",
                adapter.name
            )),
        }
    }

    /// Ask the machine's own resolver for one name.
    ///
    /// Deliberately *without* a server argument. Naming one (`-Server
    /// 8.8.8.8`) bypasses the configured resolver and queries that server
    /// directly over port 53, which corporate networks, filtering routers,
    /// VPN split-DNS setups and DNS-over-HTTPS-only configurations all block
    /// as a matter of policy. On such a machine the probe failed while name
    /// resolution was perfectly healthy, and the resulting critical finding
    /// came back on every scan — `ipconfig /flushdns` cannot unblock somebody
    /// else's firewall.
    async fn probe_name(&self, name: &str) -> DnsProbe {
        match self
            .runner
            .run_powershell(&dns_probe_script(name), Duration::from_secs(20))
            .await
        {
            Ok(out) if dns_probe_resolved(&out) => DnsProbe {
                resolved: Some(true),
                detail: format!("{name} resolved"),
            },
            // The resolver was asked and said no: the script's own line.
            Ok(out) if dns_probe_said_no(&out) => DnsProbe {
                resolved: Some(false),
                detail: format!("{name}: {}", dns_probe_failure(&out)),
            },
            // A resolver that is dead keeps the lookup waiting.
            Err(err) if is_timeout(&err) => DnsProbe {
                resolved: Some(false),
                detail: format!("{name} could not be looked up: {err}"),
            },
            // PowerShell did not start, or ended without the script's
            // line: nobody asked the resolver.
            Ok(out) => DnsProbe {
                resolved: None,
                detail: format!("{name} was not looked up: {}", dns_probe_failure(&out)),
            },
            Err(err) => DnsProbe {
                resolved: None,
                detail: format!("{name} was not looked up: {err}"),
            },
        }
    }

    /// Whether the system resolver answers at all, with the per-probe log:
    /// `Some(true)` as soon as one name resolves, `Some(false)` when none
    /// does, `None` when no probe got to ask it. A probe that did not run
    /// counted as "not resolved", and a PC on which PowerShell could not be
    /// started got a critical "DNS name resolution failed" (#272).
    ///
    /// The log is returned either way: it is what the finding's technical
    /// details show, and what the repair uses to say whether it changed
    /// anything.
    async fn resolver_state(&self) -> (Option<bool>, Vec<String>) {
        let mut log = Vec::new();
        let mut asked = false;
        for name in DNS_PROBE_NAMES {
            let probe = self.probe_name(name).await;
            log.push(probe.detail);
            match probe.resolved {
                Some(true) => return (Some(true), log),
                Some(false) => asked = true,
                None => {}
            }
        }
        (asked.then_some(false), log)
    }

    /// [`Self::resolver_state`] for a repair, which has changed something
    /// and can only call it a success when names are seen to resolve.
    async fn resolver_works(&self) -> (bool, Vec<String>) {
        let (state, log) = self.resolver_state().await;
        (state == Some(true), log)
    }

    fn build_adapter_issue(&self, connected: bool, spec: AdapterIssueSpec<'_>) -> Issue {
        let (severity, consequence) = if connected {
            (Severity::Info, spec.connected_consequence)
        } else {
            (Severity::Warning, spec.offline_consequence)
        };
        let mut issue = Issue::new(
            spec.id,
            self.id(),
            spec.title,
            "Network & DNS",
            severity,
            RiskScore::Low,
            format!(
                "{}{consequence}{}",
                spec.description_prefix, spec.description_suffix
            ),
            spec.details,
            spec.recommended_fix,
            spec.steps,
        )
        .with_benefit(RepairBenefit::Internet);
        issue.is_selected = severity == Severity::Warning;
        issue
    }

    fn build_dead_proxy_issue(&self, spec: DeadProxyIssueSpec<'_>) -> Issue {
        // A remote proxy may belong to a corporate or school network that is
        // only reachable on VPN: keep it unticked (`Medium` risk) so Easy mode
        // does not wipe it automatically off-VPN (#373).
        let risk = if spec.on_this_pc {
            RiskScore::Low
        } else {
            RiskScore::Medium
        };
        let recommended_fix = if self.auto_backup_registry {
            spec.fix_with_backup
        } else {
            spec.fix_without_backup
        };
        let mut steps = Vec::new();
        if self.auto_backup_registry {
            steps.push(format!("Back up {}", spec.backup_key));
        }
        steps.extend(spec.action_steps);
        let mut issue = Issue::new(
            spec.id,
            self.id(),
            spec.title,
            "Network & DNS",
            Severity::Warning,
            risk,
            spec.description,
            spec.details,
            recommended_fix,
            steps,
        )
        .with_benefit(spec.benefit);
        issue.is_selected = spec.on_this_pc;
        issue
    }

    /// Phase 1: enumerate physical adapters once for both DHCP and disabled checks.
    async fn scan_physical_adapters(
        &self,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Vec<PhysicalAdapter> {
        send_progress(
            progress_tx,
            self.id(),
            10,
            "Checking the network adapters' addresses...",
            Some("Get-NetAdapter / Get-NetIPAddress..."),
        )
        .await;

        match self.physical_adapters().await {
            Ok(physical) => physical,
            Err(err) => {
                self.not_checked.push(ADAPTERS_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    15,
                    "The network adapters could not be read",
                    Some(&err),
                )
                .await;
                Vec::new()
            }
        }
    }

    /// Phase 2: test DNS name resolution and, when it fails, direct IP
    /// reachability to decide whether the PC is connected at all (#272).
    async fn probe_connectivity(
        &self,
        physical: &[PhysicalAdapter],
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> ConnectivityState {
        send_progress(
            progress_tx,
            self.id(),
            12,
            "Testing DNS name resolution...",
            Some("Asking the machine's own resolver for two independent names..."),
        )
        .await;
        sleep(Duration::from_millis(150)).await;

        let (resolver, probe_log) = self.resolver_state().await;
        let dns_healthy = resolver == Some(true);
        // By address, asked only when names do not resolve.
        let ip_reachable = if dns_healthy {
            None
        } else {
            Some(self.ip_reachable().await)
        };

        // Whether this PC is connected without the adapter in question:
        // names resolve, 1.1.1.1 answers, or a physical adapter holds an
        // address. Only the adapters used to count, and only physical ones
        // with an IPv4 address: behind a Hyper-V switch or a network bridge
        // the address sits on a virtual adapter, and an adapter switched off
        // on purpose became "this PC has no network", ticked (#272). When
        // the adapters could not be read, there is none to judge by it.
        let connected = dns_healthy
            || ip_reachable == Some(true)
            || physical.iter().any(PhysicalAdapter::has_usable_address);

        ConnectivityState {
            resolver,
            probe_log,
            dns_healthy,
            ip_reachable,
            connected,
        }
    }

    /// Phase 3: flag physical adapters with DHCP failure (APIPA) or switched
    /// off in Windows. Returns `adapter_explains_offline`.
    fn scan_adapter_findings(
        &self,
        physical: &[PhysicalAdapter],
        connected: bool,
        issues: &mut Vec<Issue>,
    ) -> bool {
        for adapter in physical.iter().filter(|a| a.dhcp_failed()) {
            issues.push(self.build_adapter_issue(
                connected,
                AdapterIssueSpec {
                    id: no_dhcp_issue_id(adapter),
                    title: format!("'{}' received no address from the router", adapter.name),
                    description_prefix: "The adapter asked for an address (DHCP) and nobody answered, so Windows gave it a stand-in address from 169.254.x.x that reaches nothing. ",
                    connected_consequence: "Another adapter is connected, so this may be a cable to a device that hands out no addresses.",
                    offline_consequence: "No other adapter has an address either, so this PC is cut off from the network.",
                    description_suffix: " Usual causes: the router is off or hung, a loose cable, or a Wi-Fi connection that has not finished.",
                    details: format!(
                        "Adapter: {}\nInterfaceGuid: {}\nDHCP: enabled\nIPv4: {}",
                        adapter.name,
                        adapter.guid,
                        adapter.addresses.join(", ")
                    ),
                    recommended_fix: "Ask the DHCP server for an address again (ipconfig /renew)",
                    steps: vec![
                        format!("Run ipconfig /renew \"{}\"", adapter.name),
                        "Check that the adapter now holds a real address".to_string(),
                    ],
                },
            ));
        }

        // Physical adapters switched off in Windows.
        for adapter in physical.iter().filter(|a| a.switched_off()) {
            issues.push(self.build_adapter_issue(
                connected,
                AdapterIssueSpec {
                    id: adapter_off_issue_id(adapter),
                    title: format!("Network adapter '{}' is switched off", adapter.name),
                    description_prefix: "The adapter is disabled in Windows, so it does not connect at all. ",
                    connected_consequence: "This PC is connected without it, so it may have been switched off on purpose.",
                    offline_consequence: "No other adapter is connected, so this PC has no network.",
                    description_suffix: "",
                    details: format!(
                        "Adapter: {}\nStatus: {}\nAdminStatus: {}\nInterfaceGuid: {}",
                        adapter.name, adapter.status, adapter.admin_status, adapter.guid
                    ),
                    recommended_fix: "Switch the adapter on (Enable-NetAdapter)",
                    steps: vec![
                        format!("Enable-NetAdapter \"{}\"", adapter.name),
                        "Check that the adapter is switched on".to_string(),
                    ],
                },
            ));
        }

        // Switching an adapter on or renewing DHCP is the repair; a Winsock
        // reset or generic offline warning is not.
        !connected && physical.iter().any(|a| a.dhcp_failed() || a.switched_off())
    }

    /// Phase 4: dead manually-configured DNS servers on connected adapters.
    async fn scan_static_dns(
        &self,
        physical: &[PhysicalAdapter],
        conn: &ConnectivityState,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> bool {
        // DNS servers typed in on a connected adapter, left behind by a VPN
        // or an ad blocker that is gone. Judged only while names do not
        // resolve: asked directly, a server does not answer either where a
        // VPN keeps DNS inside its tunnel or the network lets only DNS over
        // HTTPS through, and there the servers are the ones that work. Then
        // only while the internet answers by address, since a router that
        // is off answers nothing either, and only when none of them answers.
        let mut dead_static_dns = false;
        let up: Vec<&PhysicalAdapter> = physical.iter().filter(|a| a.is_up()).collect();
        if conn.resolver != Some(false) || up.is_empty() {
            return false;
        }
        match self.tcpip_interfaces().await {
            Ok(interfaces) => {
                for adapter in up {
                    let Some((servers, log)) = self.dead_static_dns(adapter, &interfaces).await
                    else {
                        continue;
                    };
                    if conn.ip_reachable != Some(true) {
                        send_progress(
                            progress_tx,
                            self.id(),
                            18,
                            "DNS servers not judged",
                            Some(&format!(
                                "No DNS server set on '{}' answers, but neither does 1.1.1.1.",
                                adapter.name
                            )),
                        )
                        .await;
                        continue;
                    }
                    dead_static_dns = true;
                    if !adapter.dhcp {
                        let mut issue = Issue::new(
                            dead_dns_issue_id(adapter),
                            self.id(),
                            format!(
                                "'{}' uses static DNS servers that do not answer",
                                adapter.name
                            ),
                            "Network & DNS",
                            Severity::Warning,
                            RiskScore::Medium,
                            "The DNS servers set on this adapter do not answer, and DHCP is disabled (static IP configuration). Switching to automatic DNS without DHCP would leave this adapter with no DNS servers at all. Verify your static IP/DNS configuration or update the DNS servers manually in Windows Settings.",
                            format!(
                                "{TCPIP_INTERFACES_KEY}\\{}\nEnableDHCP: 0\nNameServer: {}\n{}\nping 1.1.1.1 succeeded",
                                adapter.guid,
                                servers.join(","),
                                log.join("\n")
                            ),
                            "Update the adapter's static DNS servers manually in Windows Network Settings",
                            vec![format!(
                                "Check or replace the static DNS servers ({}) on '{}' in Settings > Network & internet",
                                servers.join(", "),
                                adapter.name
                            )],
                        )
                        .with_advice_only()
                        .with_benefit(RepairBenefit::Internet);
                        issue.is_selected = false;
                        issues.push(issue);
                        continue;
                    }
                    let recommended_fix = if self.auto_backup_registry {
                        "Switch the adapter back to automatic DNS (after a registry backup)"
                    } else {
                        "Switch the adapter back to automatic DNS"
                    };
                    let mut steps = Vec::new();
                    if self.auto_backup_registry {
                        steps.push("Back up the adapter's TCP/IP settings".to_string());
                    }
                    steps.push(format!(
                        "Set-DnsClientServerAddress -InterfaceAlias \"{}\" -ResetServerAddresses",
                        adapter.name
                    ));
                    steps.push("Check that names resolve again".to_string());
                    issues.push(
                        Issue::new(
                            dead_dns_issue_id(adapter),
                            self.id(),
                            format!("'{}' uses DNS servers that do not answer", adapter.name),
                            "Network & DNS",
                            Severity::Warning,
                            RiskScore::Low,
                            "The DNS servers of this adapter were set by hand or by a program, often a VPN or an ad blocker that has since been removed, and none of them answers. Websites then do not open although the connection works. Automatic DNS uses the router's servers again.",
                            format!(
                                "{TCPIP_INTERFACES_KEY}\\{}\nNameServer: {}\n{}\nping 1.1.1.1 succeeded",
                                adapter.guid,
                                servers.join(","),
                                log.join("\n")
                            ),
                            recommended_fix,
                            steps,
                        )
                        .with_benefit(RepairBenefit::Internet),
                    );
                }
            }
            Err(err) => {
                self.not_checked.push(DNS_SERVERS_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    18,
                    "The DNS server settings could not be read",
                    Some(&err),
                )
                .await;
            }
        }
        dead_static_dns
    }

    /// Phase 5: catch-all NRPT (Name Resolution Policy Table) rules under Dnscache.
    async fn scan_nrpt_rules(
        &self,
        conn: &ConnectivityState,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> bool {
        // Orphaned VPN killswitch rules leave a catch-all `.` rule whose
        // GenericDNSServers are empty, unspecified (0.0.0.0 / ::), dead
        // loopback, or unreachable tunnel IPs.
        //
        // To avoid false positives on corporate split-DNS, DirectAccess, or
        // active VPNs:
        // - Domain-specific rules (anything other than catch-all `.`),
        //   DirectAccess rules (`ConfigOptions & 0x2`), and rules without
        //   `GenericDNSServers` enabled (`ConfigOptions & 0x8`) are ignored.
        // - Loopback / remote servers are never flagged while names resolve.
        // - Remote (non-loopback) servers are only judged when `ip_reachable`
        //   is true and every server times out.
        // - `is_selected` is `true` ONLY when DNS is actively failing while IP
        //   traffic works (`ip_reachable == Some(true)`), which rules out an
        //   active full-lockdown VPN killswitch (WFP also blocks IP). When IP
        //   is unreachable or DNS still works, findings start unselected
        //   (`is_selected = false`) so an intentional VPN lockdown or custom
        //   setup is never silently removed.
        let mut dead_nrpt = false;
        send_progress(
            progress_tx,
            self.id(),
            30,
            "Checking DNS policy rules (NRPT)...",
            Some("reg query of Dnscache\\Parameters\\DnsPolicyConfig..."),
        )
        .await;
        match self.nrpt_rules().await {
            Ok(rules) => {
                for rule in rules {
                    let Some(kind) = rule.catch_all_generic_dns() else {
                        continue;
                    };
                    let (reason, probe_lines, active_blockade) = match &kind {
                        NrptServersKind::Blackhole => {
                            let detail = match rule.raw_generic_dns_servers.as_deref() {
                                None | Some("") => {
                                    "GenericDNSServers is empty while ConfigOptions enables generic DNS redirection."
                                        .to_string()
                                }
                                Some(raw) => format!(
                                    "GenericDNSServers ('{raw}') contains no routable DNS server address."
                                ),
                            };
                            let active =
                                conn.resolver == Some(false) && conn.ip_reachable == Some(true);
                            (detail, Vec::new(), active)
                        }
                        NrptServersKind::Loopback(servers) => {
                            if conn.resolver != Some(false) {
                                continue;
                            }
                            let Some(log) = self.dns_servers_all_dead(servers).await else {
                                continue;
                            };
                            let active = conn.ip_reachable == Some(true);
                            (
                                format!(
                                    "All loopback DNS servers on this rule did not answer ({}).",
                                    servers.join(", ")
                                ),
                                log,
                                active,
                            )
                        }
                        NrptServersKind::Remote(servers) => {
                            if conn.resolver != Some(false) || conn.ip_reachable != Some(true) {
                                continue;
                            }
                            let Some(log) = self.dns_servers_all_dead(servers).await else {
                                continue;
                            };
                            (
                                format!(
                                    "All DNS servers on this rule did not answer while IP connectivity works ({}).",
                                    servers.join(", ")
                                ),
                                log,
                                true,
                            )
                        }
                    };

                    if active_blockade {
                        dead_nrpt = true;
                    }
                    let (severity, is_selected) = if active_blockade {
                        (Severity::Critical, true)
                    } else {
                        (Severity::Warning, false)
                    };
                    let key_path = rule.registry_path();
                    let label = rule
                        .comment
                        .as_deref()
                        .map(|c| format!("{} ({c})", rule.subkey_name))
                        .unwrap_or_else(|| rule.subkey_name.clone());
                    let servers_display = rule
                        .raw_generic_dns_servers
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("(empty)");
                    let mut details = vec![
                        key_path.clone(),
                        format!("Name: {}", rule.namespaces.join(", ")),
                        format!("ConfigOptions: 0x{:x}", rule.config_options),
                        format!("GenericDNSServers: {servers_display}"),
                    ];
                    if let Some(comment) = &rule.comment {
                        details.push(format!("Comment: {comment}"));
                    }
                    details.push(reason.clone());
                    details.extend(probe_lines);
                    if conn.ip_reachable == Some(true) {
                        details.push("ping 1.1.1.1 succeeded".to_string());
                    }

                    let recommended_fix = if self.auto_backup_registry {
                        "Remove the orphaned NRPT DNS policy rule (after a registry backup) and flush the DNS cache"
                    } else {
                        "Remove the orphaned NRPT DNS policy rule and flush the DNS cache"
                    };
                    let mut steps = Vec::new();
                    if self.auto_backup_registry {
                        steps.push(format!("Back up {key_path}"));
                    }
                    steps.push(format!("Delete {key_path}"));
                    steps.push("Run ipconfig /flushdns".to_string());
                    steps.push("Check that the NRPT rule is removed".to_string());

                    let description = if active_blockade {
                        format!(
                            "A catch-all Windows DNS policy rule (NRPT) intercepts every domain lookup and sends it to a dead or blackhole DNS address, blocking websites even though IP connectivity works. {reason} Uninstalled or crashed VPN clients often leave such killswitch rules behind. If you intentionally use a corporate or VPN DNS policy, review before removing."
                        )
                    } else {
                        format!(
                            "A catch-all Windows DNS policy rule (NRPT) points all domain lookups at a blackhole or unresponsive local DNS address. {reason} This is commonly left behind by a VPN killswitch, or may belong to an intentional VPN lockdown mode — left unselected so you can confirm before removing."
                        )
                    };

                    let mut issue = Issue::new(
                        nrpt_issue_id(&rule),
                        self.id(),
                        format!("Blocking DNS policy rule (NRPT): {label}"),
                        "Network & DNS",
                        severity,
                        RiskScore::Medium,
                        description,
                        details.join("\n"),
                        recommended_fix,
                        steps,
                    )
                    .with_benefit(RepairBenefit::Internet);
                    issue.is_selected = is_selected;
                    issues.push(issue);
                }
            }
            Err(err) => {
                self.not_checked.push(NRPT_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    35,
                    "DNS policy rules (NRPT) could not be read",
                    Some(&err),
                )
                .await;
            }
        }
        dead_nrpt
    }

    /// Phase 6: record the DNS resolver / offline verdict when no more specific
    /// adapter, static-DNS, or NRPT fault already explains it.
    async fn record_resolver_verdict(
        &self,
        conn: &ConnectivityState,
        dead_static_dns: bool,
        dead_nrpt: bool,
        adapter_explains_offline: bool,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        if conn.resolver.is_none() {
            // Nobody asked the resolver, so there is no verdict on it.
            self.not_checked.push(RESOLVER_NOT_CHECKED);
            send_progress(
                progress_tx,
                self.id(),
                45,
                "DNS name resolution not checked",
                Some(&conn.probe_log.join("; ")),
            )
            .await;
        } else if !conn.dns_healthy {
            let ip_reachable = conn.ip_reachable == Some(true);
            let evidence = conn.probe_log.join("\n");

            if ip_reachable && (dead_static_dns || dead_nrpt) {
                // Flushing the cache cannot bring a dead server back or remove
                // a blocking NRPT rule; the finding above names the real fault
                // and its repair.
            } else if ip_reachable {
                issues.push(
                    Issue::new(
                        "net_dns_failure",
                        self.id(),
                        "DNS name resolution failed (IP reachable)",
                        "Network & DNS",
                        Severity::Critical,
                        RiskScore::Low,
                        "Websites cannot be resolved by domain name even though IP connectivity to the internet works. The usual cause is a stale DNS cache or broken resolver settings.",
                        format!("{}\nping 1.1.1.1 succeeded", evidence),
                        "Flush the DNS cache (ipconfig /flushdns) and refresh the DHCP leases (ipconfig /registerdns)",
                        vec![
                            "Run ipconfig /flushdns".to_string(),
                            "Run ipconfig /registerdns".to_string(),
                            "Confirm that name resolution works again".to_string(),
                        ],
                    )
                    .with_benefit(RepairBenefit::Internet),
                );
            } else if adapter_explains_offline {
                // Resetting Winsock and the IP stack cannot hand out an address
                // or switch an adapter on; the adapter finding above names the
                // actual fault and its repair.
            } else {
                // A reset of Winsock and the IP stack cannot bring back a
                // router that is off, and it wipes static addresses and VPN
                // entries on the way, so this is advice.
                issues.push(
                    Issue::new(
                        "net_offline_warning",
                        self.id(),
                        "No connection to the internet",
                        "Network & DNS",
                        Severity::Warning,
                        RiskScore::Low,
                        "This PC reaches neither the internet nor a DNS server. That is almost always the router, the cable, the Wi-Fi or a VPN, not Windows.",
                        format!("{}\nping 1.1.1.1 got no reply", evidence),
                        "Restart the router and check the cable or the Wi-Fi connection",
                        vec![
                            "Restart the router and wait until it is back online".to_string(),
                            "Check the network cable, or connect to the Wi-Fi again".to_string(),
                            "Disconnect a VPN, then scan again".to_string(),
                        ],
                    )
                    .with_advice_only(),
                );
            }
        } else {
            send_progress(
                progress_tx,
                self.id(),
                45,
                "DNS resolution successful",
                Some("DNS name resolution and IP routing are working correctly."),
            )
            .await;
        }
    }

    /// Phase 7: user proxy (`ProxyEnable`/`ProxyServer`) and PAC (`AutoConfigURL`).
    async fn scan_user_proxy_and_pac(
        &self,
        offline: bool,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        send_progress(
            progress_tx,
            self.id(),
            65,
            "Checking the proxy settings...",
            Some("Internet Settings: ProxyEnable / ProxyServer / AutoConfigURL..."),
        )
        .await;

        match self.configured_internet_settings().await {
            Ok(settings) => {
                match settings.proxy_server {
                    Some(server) => {
                        let on_this_pc = proxy_is_on_this_pc(&server);
                        if offline && !on_this_pc {
                            send_progress(
                                progress_tx,
                                self.id(),
                                70,
                                "Proxy not judged",
                                Some(&format!(
                                    "This PC reaches nothing at all, so whether the proxy {server} answers says nothing."
                                )),
                            )
                            .await;
                        } else if let Err(log) = self.proxy_answers(&server).await {
                            issues.push(self.build_dead_proxy_issue(DeadProxyIssueSpec {
                                id: "net_proxy_active",
                                title: format!(
                                    "The proxy set for this user does not answer: {server}"
                                ),
                                description: format!(
                                    "Browsers and most programs connect through the proxy {server}, and nothing answers there, so their connections fail. VPN clients and debugging tools leave such a setting behind. If this PC is managed by a company or school, ask its IT first."
                                ),
                                details: format!(
                                    "{INTERNET_SETTINGS_KEY}\nProxyEnable: 1\nProxyServer: {server}\n{}",
                                    log.join("\n")
                                ),
                                on_this_pc,
                                backup_key: INTERNET_SETTINGS_KEY,
                                fix_with_backup: "Switch the proxy off (the address is kept, after a registry backup)",
                                fix_without_backup: "Switch the proxy off (the address is kept)",
                                action_steps: vec![
                                    format!("Set ProxyEnable to 0 under {INTERNET_SETTINGS_KEY}"),
                                    "Check that the proxy is switched off".to_string(),
                                ],
                                benefit: RepairBenefit::Internet,
                            }));
                        }
                    }
                    None if settings.auto_config_url.is_none() => {
                        send_progress(
                            progress_tx,
                            self.id(),
                            70,
                            "No proxy set",
                            Some("Connections go out directly."),
                        )
                        .await;
                    }
                    None => {}
                }

                if let Some(url) = settings.auto_config_url
                    && let Some(endpoint) = pac_url_endpoint(&url)
                {
                    let on_this_pc = pac_url_is_on_this_pc(&url);
                    if offline && !on_this_pc {
                        send_progress(
                            progress_tx,
                            self.id(),
                            72,
                            "PAC proxy not judged",
                            Some(&format!(
                                "This PC reaches nothing at all, so whether the PAC script server {url} answers says nothing."
                            )),
                        )
                        .await;
                    } else if let Err(why) = self.probe_endpoint(&endpoint).await {
                        issues.push(self.build_dead_proxy_issue(DeadProxyIssueSpec {
                            id: "net_autoconfig_url",
                            title: format!(
                                "The automatic proxy script (PAC) does not answer: {url}"
                            ),
                            description: format!(
                                "Windows and browsers try to fetch proxy rules from {url}, and nothing answers at {endpoint}, causing slow or failing connections. VPN clients, proxy tools, and former corporate networks often leave AutoConfigURL behind. If this PC is managed by a company or school, ask its IT first."
                            ),
                            details: format!(
                                "{INTERNET_SETTINGS_KEY}\nAutoConfigURL: {url}\n{endpoint}: {why}"
                            ),
                            on_this_pc,
                            backup_key: INTERNET_SETTINGS_KEY,
                            fix_with_backup: "Remove the unreachable AutoConfigURL (PAC) setting (after a registry backup)",
                            fix_without_backup: "Remove the unreachable AutoConfigURL (PAC) setting",
                            action_steps: vec![
                                format!("Delete AutoConfigURL under {INTERNET_SETTINGS_KEY}"),
                                "Check that AutoConfigURL is removed".to_string(),
                            ],
                            benefit: RepairBenefit::Internet,
                        }));
                    }
                }
            }
            Err(err) => {
                self.not_checked.push(PROXY_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    70,
                    "The proxy settings could not be read",
                    Some(&err),
                )
                .await;
            }
        }
    }

    /// Phase 8: WinHTTP system proxy used by services and Windows Update.
    async fn scan_winhttp_proxy(
        &self,
        offline: bool,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        match self.configured_winhttp_proxy().await {
            Ok(Some(proxy)) => {
                send_progress(
                    progress_tx,
                    self.id(),
                    75,
                    "Checking the WinHTTP proxy...",
                    Some(&format!("WinHTTP proxy: {}", proxy.server)),
                )
                .await;
                let on_this_pc = proxy_is_on_this_pc(&proxy.server);
                if offline && !on_this_pc {
                    send_progress(
                        progress_tx,
                        self.id(),
                        75,
                        "WinHTTP proxy not judged",
                        Some("This PC reaches nothing at all."),
                    )
                    .await;
                } else if let Err(log) = self.proxy_answers(&proxy.server).await {
                    issues.push(self.build_dead_proxy_issue(DeadProxyIssueSpec {
                        id: "net_winhttp_proxy_dead",
                        title: format!("Windows Update's proxy does not answer: {}", proxy.server),
                        description: format!(
                            "Windows Update, the Microsoft Store and many background services connect through the WinHTTP proxy, which is set apart from the browser's. It points at {}, and nothing answers there, so those connections fail while the browser still works. VPN clients, debugging proxies and company networks leave such a setting behind. If this PC is managed by a company, ask its IT first.",
                            proxy.server
                        ),
                        details: format!(
                            "{WINHTTP_KEY}\\WinHttpSettings\nProxy: {}\nBypass list: {}\n{}",
                            proxy.server,
                            proxy.bypass.as_deref().unwrap_or("(none)"),
                            log.join("\n")
                        ),
                        on_this_pc,
                        backup_key: WINHTTP_KEY,
                        fix_with_backup: "Switch WinHTTP back to a direct connection (netsh winhttp reset proxy, after a registry backup)",
                        fix_without_backup: "Switch WinHTTP back to a direct connection (netsh winhttp reset proxy)",
                        action_steps: vec![
                            "Run netsh winhttp reset proxy".to_string(),
                            "Check that WinHTTP no longer names a proxy".to_string(),
                        ],
                        benefit: RepairBenefit::Updates,
                    }));
                }
            }
            Ok(None) => {}
            Err(err) => {
                self.not_checked.push(WINHTTP_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    75,
                    "The WinHTTP proxy could not be read",
                    Some(&err),
                )
                .await;
            }
        }
    }

    /// Phase 9: NCSI active internet connectivity probing (`EnableActiveProbing`).
    async fn scan_ncsi_probing(
        &self,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        // Windows defaults to active (1) when the value is absent; only an
        // explicit `0` disables probing and causes false "No internet" status
        // in the taskbar, Microsoft Store, Office, and OneDrive.
        send_progress(
            progress_tx,
            self.id(),
            80,
            "Checking Windows connectivity status probing (NCSI)...",
            Some("NlaSvc\\Parameters\\Internet\\EnableActiveProbing..."),
        )
        .await;
        match self.configured_ncsi_probing().await {
            Ok(value) if ncsi_probing_disabled(value.as_ref()) => {
                let recommended_fix = if self.auto_backup_registry {
                    "Re-enable NCSI active internet probing (after a registry backup)"
                } else {
                    "Re-enable NCSI active internet probing"
                };
                let mut steps = Vec::new();
                if self.auto_backup_registry {
                    steps.push(format!(
                        "Back up {NCSI_INTERNET_KEY}\\{NCSI_ACTIVE_PROBING_VALUE}"
                    ));
                }
                steps.push(format!(
                    "Set {NCSI_ACTIVE_PROBING_VALUE} to 1 under {NCSI_INTERNET_KEY}"
                ));
                steps.push("Check that EnableActiveProbing reads back as 1".to_string());
                issues.push(
                    Issue::new(
                        "net_ncsi_probing_disabled",
                        self.id(),
                        "Windows internet connectivity check (NCSI) is disabled",
                        "Network & DNS",
                        Severity::Warning,
                        RiskScore::Low,
                        "EnableActiveProbing is set to 0, which prevents Windows' Network Connectivity Status Indicator (NCSI) from verifying internet access. Even when websites work normally, the taskbar can show 'No internet' and apps such as Microsoft Store, Office, and OneDrive may refuse to connect.",
                        format!(
                            "{NCSI_INTERNET_KEY}\\{NCSI_ACTIVE_PROBING_VALUE} = 0 (REG_DWORD; Windows default is 1)"
                        ),
                        recommended_fix,
                        steps,
                    )
                    .with_benefit(RepairBenefit::Internet),
                );
            }
            Ok(_) => {}
            Err(err) => {
                self.not_checked.push(NCSI_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    82,
                    "NCSI connectivity probing not checked",
                    Some(&err),
                )
                .await;
            }
        }
    }

    /// Phase 10: Winsock catalog provider DLL integrity.
    async fn scan_winsock_catalog(
        &self,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        send_progress(
            progress_tx,
            self.id(),
            85,
            "Checking Winsock catalog integrity...",
            Some("reg query of the Winsock catalog (Protocol_Catalog9)..."),
        )
        .await;

        let catalog = match self
            .safe_registry()
            .query_key(WINSOCK_CATALOG, RegView::Default, true)
            .await
        {
            Ok(Some(keys)) => winsock_catalog_providers(&keys).ok_or_else(|| {
                "an entry holds no provider path, or the catalog's key was not listed".to_string()
            }),
            Ok(None) => Err("reg query found no catalog".to_string()),
            Err(err) => Err(err.to_string()),
        };
        match catalog {
            // A catalog that could not be read is not one without providers
            // (#272): no finding, and the reason in the scan log.
            Err(reason) => {
                self.not_checked.push(WINSOCK_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    95,
                    "Winsock catalog not checked",
                    Some(&format!("The Winsock catalog could not be read: {reason}")),
                )
                .await;
            }
            Ok(providers) => {
                let missing: Vec<&String> = providers
                    .iter()
                    .filter(|provider| provider_is_missing(provider))
                    .map(|provider| &provider.path)
                    .collect();
                let evidence = if providers.is_empty() {
                    Some("The Winsock catalog in the registry has no entry.".to_string())
                } else if !missing.is_empty() {
                    Some(format!(
                        "Catalog entries whose provider DLL does not exist:\n{}",
                        missing
                            .iter()
                            .map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ))
                } else {
                    None
                };
                if let Some(evidence) = evidence {
                    // The reset also removes the entries of VPN and security
                    // software that is still installed, and needs a restart.
                    let recommended_fix = if self.auto_backup_registry {
                        "Reset the Winsock catalog (netsh winsock reset, after a registry backup), then restart"
                    } else {
                        "Reset the Winsock catalog (netsh winsock reset), then restart"
                    };
                    let mut steps = Vec::new();
                    if self.auto_backup_registry {
                        steps.push(format!("Back up {WINSOCK_CATALOG}"));
                    }
                    steps.push("Run netsh winsock reset".to_string());
                    steps.push("Restart Windows".to_string());
                    let mut issue = Issue::new(
                        "net_winsock_corrupt",
                        self.id(),
                        "The Winsock catalog is damaged",
                        "Network & DNS",
                        Severity::Warning,
                        RiskScore::High,
                        "The Winsock catalog names network components whose files are gone, usually left by an uninstalled VPN or security program. That breaks connections. The reset removes every added component, also those of programs still installed, which may need reinstalling afterwards.",
                        evidence,
                        recommended_fix,
                        steps,
                    )
                    .with_requires_reboot(true)
                    .with_benefit(RepairBenefit::Internet);
                    issue.is_selected = false;
                    issues.push(issue);
                } else {
                    send_progress(
                        progress_tx,
                        self.id(),
                        95,
                        "Winsock catalog intact",
                        Some("The Winsock LSP catalog is consistent."),
                    )
                    .await;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for NetworkModule {
    fn id(&self) -> &'static str {
        "network"
    }

    fn name(&self) -> &'static str {
        "Network & DNS Connectivity"
    }

    fn description(&self) -> &'static str {
        "Checks DHCP addresses, DNS resolution, NRPT rules, NCSI probing, the Winsock catalog, the TCP/IP stack and broken proxy/PAC configurations"
    }

    fn icon(&self) -> &'static str {
        "[NET]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();

        // 1-2. Enumerate physical adapters and establish DNS/IP connectivity
        // before judging adapters, static DNS, NRPT, or remote proxies (#272).
        let physical = self.scan_physical_adapters(&progress_tx).await;
        let conn = self.probe_connectivity(&physical, &progress_tx).await;

        // 3. Physical adapters with DHCP failure or switched off
        let adapter_explains_offline =
            self.scan_adapter_findings(&physical, conn.connected, &mut issues);

        // 4. Dead static DNS servers on connected adapters
        let dead_static_dns = self
            .scan_static_dns(&physical, &conn, &mut issues, &progress_tx)
            .await;

        // 5. Catch-all NRPT rules under Dnscache
        let dead_nrpt = self.scan_nrpt_rules(&conn, &mut issues, &progress_tx).await;

        // 6. Overall DNS resolution / offline verdict
        self.record_resolver_verdict(
            &conn,
            dead_static_dns,
            dead_nrpt,
            adapter_explains_offline,
            &mut issues,
            &progress_tx,
        )
        .await;

        // 7-8. User proxy, PAC (AutoConfigURL), and WinHTTP system proxy
        let offline = conn.is_offline();
        self.scan_user_proxy_and_pac(offline, &mut issues, &progress_tx)
            .await;
        self.scan_winhttp_proxy(offline, &mut issues, &progress_tx)
            .await;

        // 9. NCSI active internet connectivity probing
        self.scan_ncsi_probing(&mut issues, &progress_tx).await;

        // 10. Winsock catalog integrity
        self.scan_winsock_catalog(&mut issues, &progress_tx).await;

        // 11. TCP Receive Window Auto-Tuning, stale default routes, and CAPI2 certificate cache
        send_progress(
            &progress_tx,
            self.id(),
            96,
            "Checking TCP auto-tuning, default routes, and CAPI2 certificate cache...",
            Some("Get-NetTCPSetting, Get-NetRoute, and Application log CAPI2 Event 4107..."),
        )
        .await;
        issues.extend(tcp_tuning::scan_tcp_tuning(&*self.runner, &self.not_checked).await);
        issues.extend(routes::scan_routes(&*self.runner, &self.not_checked).await);
        issues.extend(
            capi2::scan_capi2(&*self.runner, self.auto_restart_services, &self.not_checked).await,
        );

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Network diagnostics complete",
            None,
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            id if id.starts_with("net_no_dhcp_") => self.fix_no_dhcp(id).await,
            id if id.starts_with("net_adapter_disabled_") => self.fix_adapter_off(id).await,
            id if id.starts_with("net_static_dns_dead_") => self.fix_dead_dns(id).await,
            id if id.starts_with("net_nrpt_dead_") => self.fix_nrpt_rule(id).await,
            "net_autoconfig_url" => self.fix_autoconfig_url().await,
            "net_ncsi_probing_disabled" => self.fix_ncsi_probing().await,
            "net_winhttp_proxy_dead" => self.fix_winhttp_proxy().await,
            "net_dns_failure" => {
                let _ = self
                    .runner
                    .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
                    .await;
                let _ = self
                    .runner
                    .run("ipconfig.exe", &["/registerdns"], Duration::from_secs(8))
                    .await;

                // Neither command reports whether resolution actually recovered,
                // and both exit zero on a machine whose resolver is still dead.
                // Reporting success there marked the issue fixed, and the next
                // scan raised the identical critical finding - the loop the user
                // sees. Asking the resolver again is the only honest answer.
                let (resolves, probe_log) = self.resolver_works().await;
                if resolves {
                    Ok("DNS cache flushed and DHCP leases refreshed - name resolution is working again.".to_string())
                } else {
                    Err(format!(
                        "The DNS cache was flushed and the DHCP leases refreshed, but names still do not resolve: {}. The fault is outside what WinMedic can reset - check the DNS servers configured on the adapter, the router, or an active VPN.",
                        probe_log.join("; ")
                    ))
                }
            }
            // Only Winsock: `netsh int ip reset` would also wipe static
            // addresses and DNS servers, which have nothing to do with a
            // catalog entry whose file is gone.
            "net_winsock_corrupt" => {
                let backups = [BackupSpec::key(
                    WINSOCK_CATALOG,
                    RegView::Default,
                    "Before resetting the Winsock catalog (netsh winsock reset)",
                )];
                let (_, out) = self
                    .safe_registry()
                    .run_with_backups(&backups, || async {
                        self.runner
                            .run("netsh.exe", &["winsock", "reset"], Duration::from_secs(30))
                            .await
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                if out.success {
                    Ok(
                        "The Winsock catalog was reset. It takes effect after a restart."
                            .to_string(),
                    )
                } else {
                    Err(format!(
                        "netsh winsock reset failed (exit code {:?}): {}",
                        out.exit_code,
                        [out.stdout.trim(), out.stderr.trim()].join(" ").trim()
                    ))
                }
            }
            "net_proxy_active" => self.fix_user_proxy().await,
            tcp_tuning::ISSUE_ID => tcp_tuning::fix_tcp_autotuning(&*self.runner).await,
            id if id.starts_with(routes::ISSUE_PREFIX) => {
                routes::fix_stale_route(&*self.runner, id).await
            }
            capi2::ISSUE_ID => {
                capi2::fix_capi2_cache(self.runner.clone(), self.auto_restart_services).await
            }
            _ => Err(format!("Unknown issue id: {}", issue_id)),
        }
    }
}
