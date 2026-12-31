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

use adapters::*;
use dns::*;
use ncsi::*;
use nrpt::*;
use proxy::*;
use winsock::WINSOCK_CATALOG;

use crate::engine::issue::{Issue, RepairBenefit, RiskScore, Severity};
use crate::modules::windows_rules::{
    RegCheck, RegCondition, RegFix, RegRoot, RegRule, RuleTarget, evaluate_reg_rule, fix_reg_rule,
};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, Unchecked, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::registry::{
    self, BackupSpec, InMemoryRegistryStore, RegData, RegKeyValues, RegView, RegistryError,
    RegistryStore, SafeRegistry, WindowsRegistryStore,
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
    backup_dir: PathBuf,
    auto_backup_registry: bool,
    auto_restart_services: bool,
    not_checked: Unchecked,
}

const CAT: &str = "Network & DNS";
const NCSI_RULE: RegRule = RegRule {
    id: "net_ncsi_probing_disabled",
    category: CAT,
    title: "Windows internet connectivity check (NCSI) is disabled",
    severity: Severity::Warning,
    risk: RiskScore::Low,
    description: "EnableActiveProbing is 0, causing false 'No internet' status.",
    recommendation: "Re-enable NCSI active internet probing",
    benefit: Some(RepairBenefit::Internet),
    requires_reboot: false,
    selected_by_default: true,
    backup_value: true,
    checks: &[RegCheck {
        root: RegRoot::HklmSystemCcs,
        subkey: r"Services\NlaSvc\Parameters\Internet",
        value: NCSI_ACTIVE_PROBING_VALUE,
        view: RegView::Default,
        fault: RegCondition::DwordEq(0),
        fix: RegFix::SetDword(1),
    }],
};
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

struct Conn {
    resolver: Option<bool>,
    log: Vec<String>,
    ip_ok: Option<bool>,
    connected: bool,
}

impl Conn {
    /// With nothing reachable at all, a remote proxy cannot be judged.
    fn offline(&self) -> bool {
        self.resolver == Some(false) && self.ip_ok == Some(false)
    }
}

impl Default for NetworkModule {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkModule {
    pub fn new() -> Self {
        let r: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let reg: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(r.clone()));
        Self::with_runner(r).with_registry(reg)
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            registry: Arc::new(InMemoryRegistryStore::new()),
            proxy_probe: real_proxy_probe(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            auto_backup_registry: true,
            auto_restart_services: true,
            not_checked: Default::default(),
        }
    }

    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }
    pub fn backing_up_registry(mut self, enabled: bool) -> Self {
        self.auto_backup_registry = enabled;
        self
    }
    pub fn restarting_services(mut self, enabled: bool) -> Self {
        self.auto_restart_services = enabled;
        self
    }
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }
    pub fn with_proxy_probe(mut self, probe: ProxyProbe) -> Self {
        self.proxy_probe = probe;
        self
    }

    fn reg(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.auto_backup_registry)
    }

    async fn reg_q(&self, key: &str, rec: bool) -> Result<Vec<RegKeyValues>, String> {
        let q = self.reg().query_key(key, RegView::Default, rec).await;
        Ok(q.map_err(|e| e.to_string())?.unwrap_or_default())
    }

    async fn step(&self, tx: &Option<Sender<ModuleProgress>>, p: u8, msg: &str, det: &str) {
        send_progress(tx, "network", p, msg, (!det.is_empty()).then_some(det)).await;
    }

    #[allow(clippy::too_many_arguments)]
    fn issue(
        id: impl Into<String>,
        title: impl Into<String>,
        sev: Severity,
        risk: RiskScore,
        desc: impl Into<String>,
        det: impl Into<String>,
        fix: impl Into<String>,
        steps: Vec<String>,
    ) -> Issue {
        let issue = Issue::new(id, "network", title, CAT, sev, risk, desc, det, fix, steps);
        let kind = crate::utils::usage_data::fix_kind(&issue.id);
        issue
            .with_repair_phase(crate::engine::issue::RepairPhase::NetworkAndTime)
            .with_fix_kind(kind)
    }

    fn bkp_steps(&self, bkp: String, act: &[&str]) -> Vec<String> {
        let mut s: Vec<String> = self
            .auto_backup_registry
            .then_some(bkp)
            .into_iter()
            .collect();
        s.extend(act.iter().map(|x| (*x).to_string()));
        s
    }

    fn bkp_fix<'a>(&self, with: &'a str, without: &'a str) -> &'a str {
        if self.auto_backup_registry {
            with
        } else {
            without
        }
    }

    fn add_proxy(
        &self,
        out: &mut Vec<Issue>,
        id: &'static str,
        meta: (&str, &str, &str, &str, &str),
        det: String,
        local: bool,
        benefit: RepairBenefit,
    ) {
        let (title, desc, bkp_key, fix_bkp, act) = meta;
        // Remote proxies may belong to corporate/VPN networks; keep unticked at Medium risk.
        let risk = if local {
            RiskScore::Low
        } else {
            RiskScore::Medium
        };
        let fix = self.bkp_fix(fix_bkp, act);
        let steps = self.bkp_steps(format!("Back up {bkp_key}"), &[act, "Verify"]);
        let mut i = Self::issue(id, title, Severity::Warning, risk, desc, det, fix, steps)
            .with_benefit(benefit);
        i.is_selected = local;
        out.push(i);
    }

    async fn winhttp_proxy(&self) -> Result<Option<WinHttpProxy>, String> {
        let k = self.reg_q(WINHTTP_KEY, false).await?;
        Ok(registry::find(&k, WINHTTP_KEY, "WinHttpSettings").and_then(|v| winhttp_proxy(&v.data)))
    }

    async fn inet_settings(&self) -> Result<UserInternetSettings, String> {
        Ok(parse_user_internet_settings(
            &self.reg_q(INTERNET_SETTINGS_KEY, false).await?,
        ))
    }

    async fn probe_ep(&self, ep: &str) -> Result<(), String> {
        let (p, t) = (self.proxy_probe.clone(), ep.to_string());
        tokio::task::spawn_blocking(move || p(&t))
            .await
            .unwrap_or_else(|e| Err(e.to_string()))
    }

    async fn proxy_answers(&self, server: &str) -> Result<(), Vec<String>> {
        let mut log = Vec::new();
        for ep in proxy_endpoints(server) {
            match self.probe_ep(&ep).await {
                Ok(()) => return Ok(()),
                Err(why) => log.push(format!("{ep}: {why}")),
            }
        }
        if log.is_empty() { Ok(()) } else { Err(log) }
    }

    async fn nrpt_rules(&self) -> Result<Vec<NrptRule>, String> {
        Ok(parse_nrpt_rules(&self.reg_q(NRPT_KEY, true).await?))
    }

    async fn adapters(&self) -> Result<Vec<PhysicalAdapter>, String> {
        let r = self
            .runner
            .ps_json::<Vec<PhysicalAdapter>>(ADAPTERS_SCRIPT, Duration::from_secs(20))
            .await;
        r.map(|v| v.into_iter().filter(|a| a.guid.starts_with('{')).collect())
    }

    async fn servers_all_dead(&self, servers: &[String]) -> Option<Vec<String>> {
        if servers.is_empty() {
            return None;
        }
        let mut log = Vec::new();
        for s in servers {
            let out = self
                .runner
                .run_powershell(&server_probe_script(s), Duration::from_secs(20))
                .await
                .ok()?;
            if !server_timed_out(&out) {
                return None;
            }
            log.push(format!("{s}: {}", dns_probe_failure(&out)));
        }
        Some(log)
    }

    async fn ip_reachable(&self) -> bool {
        let args = ["-n", "1", "-w", "1500", "1.1.1.1"];
        self.runner
            .run("ping.exe", &args, Duration::from_secs(4))
            .await
            .is_ok_and(|o| o.stdout.contains("TTL="))
    }

    /// Queries the machine's own resolver without `-Server` to respect VPN split-DNS and DoH.
    async fn resolver_state(&self) -> (Option<bool>, Vec<String>) {
        let (mut log, mut asked) = (Vec::new(), false);
        for name in DNS_PROBE_NAMES {
            let probe = match self
                .runner
                .run_powershell(&dns_probe_script(name), Duration::from_secs(20))
                .await
            {
                Ok(o) if dns_probe_resolved(&o) => DnsProbe {
                    resolved: Some(true),
                    detail: format!("{name} resolved"),
                },
                Ok(o) if dns_probe_said_no(&o) => DnsProbe {
                    resolved: Some(false),
                    detail: format!("{name}: {}", dns_probe_failure(&o)),
                },
                Err(e) if e.is_timeout() => DnsProbe {
                    resolved: Some(false),
                    detail: format!("{name} timed out: {e}"),
                },
                Ok(o) => DnsProbe {
                    resolved: None,
                    detail: format!("{name} unchecked: {}", dns_probe_failure(&o)),
                },
                Err(e) => DnsProbe {
                    resolved: None,
                    detail: format!("{name} unchecked: {e}"),
                },
            };
            log.push(probe.detail);
            match probe.resolved {
                Some(true) => return (Some(true), log),
                Some(false) => asked = true,
                None => {}
            }
        }
        (asked.then_some(false), log)
    }

    async fn resolver_ok(&self) -> (bool, Vec<String>) {
        let (s, log) = self.resolver_state().await;
        (s == Some(true), log)
    }

    fn scan_adapters(
        &self,
        physical: &[PhysicalAdapter],
        connected: bool,
        out: &mut Vec<Issue>,
    ) -> bool {
        let (sev, sel) = if connected {
            (Severity::Info, false)
        } else {
            (Severity::Warning, true)
        };
        for a in physical {
            let item = if a.dhcp_failed() {
                Some((
                    no_dhcp_issue_id(a),
                    format!("'{}' received no address from the router", a.name),
                    "DHCP got no answer; Windows assigned 169.254.x.x.",
                    format!(
                        "Adapter: {}\nInterfaceGuid: {}\nDHCP: enabled\nIPv4: {}",
                        a.name,
                        a.guid,
                        a.addresses.join(", ")
                    ),
                    "Renew DHCP (ipconfig /renew)",
                    format!("Run ipconfig /renew \"{}\"", a.name),
                ))
            } else if a.switched_off() {
                Some((
                    adapter_off_issue_id(a),
                    format!("Network adapter '{}' is switched off", a.name),
                    "The adapter is disabled in Windows.",
                    format!(
                        "Adapter: {}\nStatus: {}\nAdminStatus: {}\nInterfaceGuid: {}",
                        a.name, a.status, a.admin_status, a.guid
                    ),
                    "Switch adapter on (Enable-NetAdapter)",
                    format!("Enable-NetAdapter \"{}\"", a.name),
                ))
            } else {
                None
            };
            if let Some((id, title, desc, det, fix, cmd)) = item {
                let mut i = Self::issue(
                    id,
                    title,
                    sev,
                    RiskScore::Low,
                    desc,
                    det,
                    fix,
                    vec![cmd, "Verify".into()],
                )
                .with_benefit(RepairBenefit::Internet);
                i.is_selected = sel;
                out.push(i);
            }
        }
        !connected && physical.iter().any(|a| a.dhcp_failed() || a.switched_off())
    }

    async fn scan_static_dns(
        &self,
        physical: &[PhysicalAdapter],
        conn: &Conn,
        out: &mut Vec<Issue>,
        tx: &Option<Sender<ModuleProgress>>,
    ) -> bool {
        let up: Vec<&PhysicalAdapter> = physical.iter().filter(|a| a.is_up()).collect();
        if conn.resolver != Some(false) || up.is_empty() {
            return false;
        }
        let ifaces = match self.reg_q(TCPIP_INTERFACES_KEY, true).await {
            Ok(v) => v,
            Err(e) => {
                self.not_checked.push(DNS_SERVERS_NOT_CHECKED);
                self.step(tx, 18, "DNS settings unreadable", &e).await;
                return false;
            }
        };
        let mut dead = false;
        for a in up {
            let srvs = static_dns_servers(&ifaces, &a.guid);
            let Some(log) = self.servers_all_dead(&srvs).await else {
                continue;
            };
            if conn.ip_ok != Some(true) {
                continue;
            }
            dead = true;
            let joined = srvs.join(",");
            if !a.dhcp {
                let det = format!(
                    "{TCPIP_INTERFACES_KEY}\\{}\nEnableDHCP: 0\nNameServer: {joined}\n{}\nping 1.1.1.1 succeeded",
                    a.guid,
                    log.join("\n")
                );
                let mut i = Self::issue(
                    dead_dns_issue_id(a),
                    format!("'{}' uses static DNS servers that do not answer", a.name),
                    Severity::Warning,
                    RiskScore::Medium,
                    "Static DNS servers do not answer and DHCP is disabled.",
                    det,
                    "Update static DNS servers manually",
                    vec![format!("Check DNS ({joined}) on '{}'", a.name)],
                )
                .with_advice_only()
                .with_benefit(RepairBenefit::Internet);
                i.is_selected = false;
                out.push(i);
            } else {
                let det = format!(
                    "{TCPIP_INTERFACES_KEY}\\{}\nNameServer: {joined}\n{}\nping 1.1.1.1 succeeded",
                    a.guid,
                    log.join("\n")
                );
                let cmd = format!(
                    "Set-DnsClientServerAddress -InterfaceAlias \"{}\" -ResetServerAddresses",
                    a.name
                );
                let steps = self.bkp_steps("Back up adapter TCP/IP key".into(), &[&cmd, "Verify"]);
                out.push(
                    Self::issue(
                        dead_dns_issue_id(a),
                        format!("'{}' uses DNS servers that do not answer", a.name),
                        Severity::Warning,
                        RiskScore::Low,
                        "Static DNS servers do not answer; reset to DHCP DNS.",
                        det,
                        self.bkp_fix(
                            "Reset to automatic DNS (backup first)",
                            "Reset to automatic DNS",
                        ),
                        steps,
                    )
                    .with_benefit(RepairBenefit::Internet),
                );
            }
        }
        dead
    }

    async fn scan_nrpt(
        &self,
        conn: &Conn,
        out: &mut Vec<Issue>,
        tx: &Option<Sender<ModuleProgress>>,
    ) -> bool {
        self.step(
            tx,
            30,
            "Checking DNS policy rules (NRPT)...",
            "DnsPolicyConfig",
        )
        .await;
        let rules = match self.nrpt_rules().await {
            Ok(v) => v,
            Err(e) => {
                self.not_checked.push(NRPT_NOT_CHECKED);
                self.step(tx, 35, "NRPT rules unreadable", &e).await;
                return false;
            }
        };
        let mut dead = false;
        for rule in rules {
            let Some(kind) = rule.catch_all_generic_dns() else {
                continue;
            };
            // Select automatically only when DNS fails while IP traffic works (rules out active VPN killswitches).
            let (reason, plog, active) = match &kind {
                NrptServersKind::Blackhole => (
                    format!(
                        "GenericDNSServers ('{}') has no routable address.",
                        rule.raw_generic_dns_servers.as_deref().unwrap_or("")
                    ),
                    Vec::new(),
                    conn.resolver == Some(false) && conn.ip_ok == Some(true),
                ),
                NrptServersKind::Loopback(s) if conn.resolver == Some(false) => {
                    let Some(l) = self.servers_all_dead(s).await else {
                        continue;
                    };
                    (
                        format!("Loopback DNS unresponsive ({}).", s.join(", ")),
                        l,
                        conn.ip_ok == Some(true),
                    )
                }
                NrptServersKind::Remote(s)
                    if conn.resolver == Some(false) && conn.ip_ok == Some(true) =>
                {
                    let Some(l) = self.servers_all_dead(s).await else {
                        continue;
                    };
                    (
                        format!("Remote DNS unresponsive while IP works ({}).", s.join(", ")),
                        l,
                        true,
                    )
                }
                _ => continue,
            };
            dead |= active;
            let key = rule.registry_path();
            let raw = rule
                .raw_generic_dns_servers
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("(empty)");
            let mut det = vec![
                key.clone(),
                format!("Name: {}", rule.namespaces.join(", ")),
                format!("ConfigOptions: 0x{:x}", rule.config_options),
                format!("GenericDNSServers: {raw}"),
            ];
            if let Some(c) = &rule.comment {
                det.push(format!("Comment: {c}"));
            }
            det.push(reason.clone());
            det.extend(plog);
            if conn.ip_ok == Some(true) {
                det.push("ping 1.1.1.1 succeeded".into());
            }
            let del = format!("Delete {key}");
            let steps = self.bkp_steps(
                format!("Back up {key}"),
                &[&del, "ipconfig /flushdns", "Verify"],
            );
            let sev = if active {
                Severity::Critical
            } else {
                Severity::Warning
            };
            let mut i = Self::issue(
                nrpt_issue_id(&rule),
                format!("Blocking DNS policy rule (NRPT): {}", rule.subkey_name),
                sev,
                RiskScore::Medium,
                format!("Catch-all NRPT rule sends lookups to a dead/blackhole address. {reason}"),
                det.join("\n"),
                self.bkp_fix(
                    "Remove NRPT rule (backup first) and flush DNS",
                    "Remove NRPT rule and flush DNS",
                ),
                steps,
            )
            .with_benefit(RepairBenefit::Internet);
            i.is_selected = active;
            out.push(i);
        }
        dead
    }

    async fn scan_proxies_and_ncsi(
        &self,
        offline: bool,
        out: &mut Vec<Issue>,
        tx: &Option<Sender<ModuleProgress>>,
    ) {
        self.step(tx, 65, "Checking proxy settings...", "").await;
        match self.inet_settings().await {
            Ok(s) => {
                if let Some(srv) = s.proxy_server {
                    let local = proxy_is_on_this_pc(&srv);
                    if !(offline && !local)
                        && let Err(log) = self.proxy_answers(&srv).await
                    {
                        let det = format!(
                            "{INTERNET_SETTINGS_KEY}\nProxyEnable: 1\nProxyServer: {srv}\n{}",
                            log.join("\n")
                        );
                        self.add_proxy(
                            out,
                            "net_proxy_active",
                            (
                                &format!("Dead user proxy: {srv}"),
                                "Configured proxy does not answer. Ask IT first on managed PCs.",
                                INTERNET_SETTINGS_KEY,
                                "Disable proxy (backup first)",
                                "Set ProxyEnable = 0",
                            ),
                            det,
                            local,
                            RepairBenefit::Internet,
                        );
                    }
                }
                if let Some(url) = s.auto_config_url
                    && let Some(ep) = pac_url_endpoint(&url)
                {
                    let local = pac_url_is_on_this_pc(&url);
                    if !(offline && !local)
                        && let Err(why) = self.probe_ep(&ep).await
                    {
                        let det =
                            format!("{INTERNET_SETTINGS_KEY}\nAutoConfigURL: {url}\n{ep}: {why}");
                        self.add_proxy(out, "net_autoconfig_url", (&format!("Dead PAC script: {url}"), "PAC AutoConfigURL server does not answer. Ask IT first on managed PCs.", INTERNET_SETTINGS_KEY, "Remove AutoConfigURL (backup first)", "Delete AutoConfigURL"), det, local, RepairBenefit::Internet);
                    }
                }
            }
            Err(e) => {
                self.not_checked.push(PROXY_NOT_CHECKED);
                self.step(tx, 70, "Proxy settings unreadable", &e).await;
            }
        }
        match self.winhttp_proxy().await {
            Ok(Some(p)) => {
                let local = proxy_is_on_this_pc(&p.server);
                if !(offline && !local)
                    && let Err(log) = self.proxy_answers(&p.server).await
                {
                    let det = format!(
                        "{WINHTTP_KEY}\\WinHttpSettings\nProxy: {}\nBypass list: {}\n{}",
                        p.server,
                        p.bypass.as_deref().unwrap_or("(none)"),
                        log.join("\n")
                    );
                    self.add_proxy(
                        out,
                        "net_winhttp_proxy_dead",
                        (
                            &format!("Dead WinHTTP proxy: {}", p.server),
                            "Windows Update/services proxy does not answer.",
                            WINHTTP_KEY,
                            "Reset WinHTTP proxy (backup first)",
                            "netsh winhttp reset proxy",
                        ),
                        det,
                        local,
                        RepairBenefit::Updates,
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                self.not_checked.push(WINHTTP_NOT_CHECKED);
                self.step(tx, 75, "WinHTTP proxy unreadable", &e).await;
            }
        }
        let safe = self.reg();
        match evaluate_reg_rule(&RuleTarget::Online(&safe), &NCSI_RULE).await {
            Ok(Some(hit)) => out.push(hit.to_issue("network", self.auto_backup_registry)),
            Ok(None) => {}
            Err(e) => {
                self.not_checked.push(NCSI_NOT_CHECKED);
                self.step(tx, 82, "NCSI unchecked", &e).await;
            }
        }
    }

    async fn scan_winsock(&self, out: &mut Vec<Issue>, tx: &Option<Sender<ModuleProgress>>) {
        let providers = match self.reg_q(WINSOCK_CATALOG, true).await.and_then(|k| {
            winsock_catalog_providers(&k).ok_or_else(|| "missing or unreadable".into())
        }) {
            Ok(p) => p,
            Err(e) => {
                self.not_checked.push(WINSOCK_NOT_CHECKED);
                self.step(tx, 95, "Winsock unchecked", &e).await;
                return;
            }
        };
        let missing: Vec<&str> = providers
            .iter()
            .filter(|p| provider_is_missing(p))
            .map(|p| p.path.as_str())
            .collect();
        let ev = if providers.is_empty() {
            Some("The Winsock catalog in the registry has no entry.".to_string())
        } else if !missing.is_empty() {
            Some(format!(
                "Catalog entries whose provider DLL does not exist:\n{}",
                missing.join("\n")
            ))
        } else {
            None
        };
        if let Some(ev) = ev {
            let steps = self.bkp_steps(
                format!("Back up {WINSOCK_CATALOG}"),
                &["netsh winsock reset", "Restart Windows"],
            );
            let mut i = Self::issue(
                "net_winsock_corrupt",
                "The Winsock catalog is damaged",
                Severity::Warning,
                RiskScore::High,
                "Missing provider DLLs in Winsock catalog; reset removes all added providers.",
                ev,
                self.bkp_fix(
                    "Reset Winsock (backup first), then restart",
                    "Reset Winsock, then restart",
                ),
                steps,
            )
            .with_requires_reboot(true)
            .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
            .with_benefit(RepairBenefit::Internet);
            i.is_selected = false;
            out.push(i);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fix_reg_val(
        &self,
        key: &str,
        name: &str,
        val: Option<u32>,
        bkp_reason: String,
        bkp_value_only: bool,
        fail_msg: &str,
        ok_msg: String,
    ) -> Result<String, String> {
        let bkp = if bkp_value_only {
            BackupSpec::value(key, name, RegView::Default, bkp_reason)
        } else {
            BackupSpec::key(key, RegView::Default, bkp_reason)
        };
        let res = match val {
            Some(d) => {
                self.reg()
                    .set_value_verified(key, name, &RegData::Dword(d), RegView::Default, Some(bkp))
                    .await
            }
            None => {
                self.reg()
                    .delete_value_verified(key, name, RegView::Default, Some(bkp))
                    .await
            }
        };
        res.map_err(|e| match e {
            RegistryError::StillPresent { .. } | RegistryError::VerifyMismatch { .. } => {
                fail_msg.to_string()
            }
            o => o.to_string(),
        })?;
        Ok(ok_msg)
    }

    async fn fix_winhttp(&self) -> Result<String, String> {
        let Some(bef) = self.winhttp_proxy().await? else {
            return Ok("WinHTTP already direct.".into());
        };
        let bkps = [BackupSpec::key(
            WINHTTP_KEY,
            RegView::Default,
            format!("Before resetting WinHTTP '{}'", bef.server),
        )];
        let (_, out) = self
            .reg()
            .run_with_backups(&bkps, || {
                self.runner.run(
                    "netsh.exe",
                    &["winhttp", "reset", "proxy"],
                    Duration::from_secs(15),
                )
            })
            .await
            .map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!(
                "netsh winhttp reset proxy failed ({:?}): {}",
                out.exit_code,
                out.error_detail()
            ));
        }
        match self.winhttp_proxy().await? {
            None => Ok(format!(
                "WinHTTP is direct again. Restore with `{}`.",
                bef.restore_command()
            )),
            Some(s) => Err(format!("WinHTTP still points at {}.", s.server)),
        }
    }

    async fn fix_nrpt(&self, id: &str) -> Result<String, String> {
        let Some(rule) = find_nrpt_rule_for_issue(self.nrpt_rules().await?, id) else {
            return Ok("NRPT rule already removed.".into());
        };
        let Some(kind) = rule.catch_all_generic_dns() else {
            return Ok("NRPT rule is no longer catch-all.".into());
        };
        if !matches!(kind, NrptServersKind::Blackhole) && self.resolver_ok().await.0 {
            return Ok("Names resolve; NRPT rule left intact.".into());
        }
        if !is_safe_subkey_name(&rule.subkey_name) {
            return Err(format!("Unsafe NRPT subkey '{}'.", rule.subkey_name));
        }
        let key = rule.registry_path();
        let bkp = BackupSpec::key(
            &key,
            RegView::Default,
            format!("Before removing NRPT '{}'", rule.subkey_name),
        );
        self.reg()
            .delete_key_verified(&key, RegView::Default, Some(bkp))
            .await
            .map_err(|e| match e {
                RegistryError::StillPresent { .. } => {
                    format!("NRPT '{}' still present.", rule.subkey_name)
                }
                o => o.to_string(),
            })?;
        let _ = self
            .runner
            .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
            .await;
        if self
            .nrpt_rules()
            .await?
            .iter()
            .any(|r| r.subkey_name.eq_ignore_ascii_case(&rule.subkey_name))
        {
            return Err(format!("NRPT '{}' still present.", rule.subkey_name));
        }
        Ok(format!(
            "Removed NRPT rule '{}' and flushed DNS cache.",
            rule.subkey_name
        ))
    }

    async fn fix_dead_dns(&self, id: &str) -> Result<String, String> {
        let ifaces = self.reg_q(TCPIP_INTERFACES_KEY, true).await?;
        let Some(a) =
            find_adapter_for_issue(self.adapters().await?, id, "net_static_dns_dead_", |x| {
                !static_dns_servers(&ifaces, &x.guid).is_empty()
            })
        else {
            return Ok("Adapter no longer present.".into());
        };
        if !a.dhcp {
            return Err(format!("'{}' uses a static IP (DHCP disabled).", a.name));
        }
        if static_dns_servers(&ifaces, &a.guid).is_empty() {
            return Ok(format!("'{}' already uses automatic DNS.", a.name));
        }
        if self.resolver_ok().await.0 {
            return Ok(format!("Names resolve with '{}' DNS.", a.name));
        }
        let mut bkps = vec![BackupSpec::key(
            format!(r"{TCPIP_INTERFACES_KEY}\{}", a.guid),
            RegView::Default,
            format!("Before resetting DNS of '{}'", a.name),
        )];
        // `Set-DnsClientServerAddress -ResetServerAddresses` also resets IPv6 DNS servers.
        let k6 = format!(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{}",
            a.guid
        );
        if self.auto_backup_registry
            && let Ok(Some(ks)) = self.reg().query_key(&k6, RegView::Default, false).await
            && ks.iter().any(|k| {
                k.key.to_ascii_lowercase().contains("tcpip6")
                    && k.value("NameServer")
                        .is_some_and(|v| !v.data.trim().is_empty())
            })
        {
            bkps.push(BackupSpec::key(
                k6,
                RegView::Default,
                format!("Before resetting IPv6 DNS of '{}'", a.name),
            ));
        }
        let script = reset_dns_script(&a.guid);
        let (_, out) = self
            .reg()
            .run_with_backups(&bkps, || {
                self.runner.run_powershell(&script, Duration::from_secs(30))
            })
            .await
            .map_err(|e| e.to_string())?;
        let still = static_dns_servers(&self.reg_q(TCPIP_INTERFACES_KEY, true).await?, &a.guid);
        if !still.is_empty() {
            return Err(format!(
                "'{}' still uses {} ({:?}): {}",
                a.name,
                still.join(", "),
                out.exit_code,
                out.error_detail()
            ));
        }
        match self.resolver_ok().await {
            (true, _) => Ok(format!(
                "'{}' uses automatic DNS and names resolve.",
                a.name
            )),
            (false, l) => Err(format!(
                "'{}' reset, but DNS still fails: {}.",
                a.name,
                l.join("; ")
            )),
        }
    }

    async fn fix_adapter_off(&self, id: &str) -> Result<String, String> {
        let Some(a) = find_adapter_for_issue(
            self.adapters().await?,
            id,
            "net_adapter_disabled_",
            PhysicalAdapter::switched_off,
        ) else {
            return Ok("Adapter gone.".into());
        };
        if !a.switched_off() {
            return Ok(format!("'{}' already enabled.", a.name));
        }
        let out = self
            .runner
            .run_powershell(&enable_adapter_script(&a.guid), Duration::from_secs(30))
            .await?;
        match self
            .adapters()
            .await?
            .into_iter()
            .find(|x| x.guid.eq_ignore_ascii_case(&a.guid))
        {
            Some(x) if !x.switched_off() => Ok(format!("'{}' enabled.", a.name)),
            _ => Err(format!(
                "'{}' still off ({:?}): {}",
                a.name,
                out.exit_code,
                out.error_detail()
            )),
        }
    }

    async fn fix_no_dhcp(&self, id: &str) -> Result<String, String> {
        let up: Vec<_> = self
            .adapters()
            .await?
            .into_iter()
            .filter(PhysicalAdapter::is_up)
            .collect();
        let Some(a) = find_adapter_for_issue(up, id, "net_no_dhcp_", PhysicalAdapter::dhcp_failed)
        else {
            return Ok("Adapter disconnected.".into());
        };
        if !a.dhcp_failed() {
            return Ok(format!("'{}' already holds DHCP address.", a.name));
        }
        let _ = self
            .runner
            .run(
                "ipconfig.exe",
                &["/renew", &a.name],
                Duration::from_secs(90),
            )
            .await;
        match self
            .adapters()
            .await?
            .into_iter()
            .find(|x| x.guid.eq_ignore_ascii_case(&a.guid))
        {
            Some(x) if x.has_usable_address() => Ok(format!(
                "'{}' got DHCP address: {}.",
                x.name,
                x.addresses.join(", ")
            )),
            _ => Err(format!("'{}' received no DHCP answer.", a.name)),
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
        "Checks DHCP addresses, DNS resolution, NRPT rules, NCSI probing, Winsock, TCP auto-tuning, routes, CAPI2, and proxies"
    }
    fn icon(&self) -> &'static str {
        "[NET]"
    }
    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        let mut out = Vec::new();
        self.not_checked.clear();
        self.step(&tx, 10, "Checking network adapters...", "").await;
        let physical = match self.adapters().await {
            Ok(p) => p,
            Err(e) => {
                self.not_checked.push(ADAPTERS_NOT_CHECKED);
                self.step(&tx, 15, "Adapters unreadable", &e).await;
                Vec::new()
            }
        };
        sleep(Duration::from_millis(150)).await;
        let (resolver, log) = self.resolver_state().await;
        let dns_ok = resolver == Some(true);
        let ip_ok = if dns_ok {
            None
        } else {
            Some(self.ip_reachable().await)
        };
        let conn = Conn {
            resolver,
            log,
            ip_ok,
            connected: dns_ok
                || ip_ok == Some(true)
                || physical.iter().any(PhysicalAdapter::has_usable_address),
        };
        let ad_explains = self.scan_adapters(&physical, conn.connected, &mut out);
        let dead_dns = self.scan_static_dns(&physical, &conn, &mut out, &tx).await;
        let dead_nrpt = self.scan_nrpt(&conn, &mut out, &tx).await;
        if conn.resolver.is_none() {
            self.not_checked.push(RESOLVER_NOT_CHECKED);
            self.step(&tx, 45, "DNS unchecked", &conn.log.join("; "))
                .await;
        } else if !dns_ok && conn.ip_ok == Some(true) && !dead_dns && !dead_nrpt {
            out.push(
                Self::issue(
                    "net_dns_failure",
                    "DNS name resolution failed (IP reachable)",
                    Severity::Critical,
                    RiskScore::Low,
                    "Websites cannot be resolved by name even though IP works.",
                    format!("{}\nping 1.1.1.1 succeeded", conn.log.join("\n")),
                    "Flush DNS cache and refresh leases",
                    vec![
                        "ipconfig /flushdns".into(),
                        "ipconfig /registerdns".into(),
                        "Verify".into(),
                    ],
                )
                .with_benefit(RepairBenefit::Internet),
            );
        } else if !dns_ok && conn.ip_ok != Some(true) && !ad_explains {
            out.push(
                Self::issue(
                    "net_offline_warning",
                    "No connection to the internet",
                    Severity::Warning,
                    RiskScore::Low,
                    "Neither the internet nor DNS answers. Usually router, cable, Wi-Fi, or VPN.",
                    format!("{}\nping 1.1.1.1 got no reply", conn.log.join("\n")),
                    "Restart the router and check cable or Wi-Fi",
                    vec![
                        "Restart router".into(),
                        "Check cable/Wi-Fi".into(),
                        "Disconnect VPN and rescan".into(),
                    ],
                )
                .with_advice_only(),
            );
        }
        self.scan_proxies_and_ncsi(conn.offline(), &mut out, &tx)
            .await;
        self.scan_winsock(&mut out, &tx).await;
        out.extend(tcp_tuning::scan_tcp_tuning(&*self.runner, &self.not_checked).await);
        out.extend(routes::scan_routes(&*self.runner, &self.not_checked).await);
        out.extend(
            capi2::scan_capi2(&*self.runner, self.auto_restart_services, &self.not_checked).await,
        );
        self.step(&tx, 100, "Network diagnostics complete", "")
            .await;
        Ok(out)
    }

    async fn fix(&self, id: &str, _tx: Option<Sender<FixProgress>>) -> Result<String, String> {
        match id {
            x if x.starts_with("net_no_dhcp_") => self.fix_no_dhcp(x).await,
            x if x.starts_with("net_adapter_disabled_") => self.fix_adapter_off(x).await,
            x if x.starts_with("net_static_dns_dead_") => self.fix_dead_dns(x).await,
            x if x.starts_with("net_nrpt_dead_") => self.fix_nrpt(x).await,
            "net_autoconfig_url" => {
                let Some(url) = self.inet_settings().await?.auto_config_url else {
                    return Ok("No AutoConfigURL configured.".into());
                };
                self.fix_reg_val(
                    INTERNET_SETTINGS_KEY,
                    "AutoConfigURL",
                    None,
                    format!("Before removing AutoConfigURL '{url}'"),
                    false,
                    &format!("AutoConfigURL '{url}' still present."),
                    format!("Removed AutoConfigURL '{url}'."),
                )
                .await
            }
            "net_ncsi_probing_disabled" => {
                let safe = self.reg();
                let changed = fix_reg_rule(
                    &RuleTarget::Online(&safe),
                    &NCSI_RULE,
                    "Before re-enabling NCSI active internet probing",
                )
                .await?;
                Ok(if changed.is_empty() {
                    "NCSI already enabled.".into()
                } else {
                    "NCSI active internet probing re-enabled.".into()
                })
            }
            "net_winhttp_proxy_dead" => self.fix_winhttp().await,
            "net_proxy_active" => {
                let Some(srv) = self.inet_settings().await?.proxy_server else {
                    return Ok("Proxy already disabled.".into());
                };
                self.fix_reg_val(
                    INTERNET_SETTINGS_KEY,
                    "ProxyEnable",
                    Some(0),
                    format!("Before disabling proxy '{srv}'"),
                    false,
                    &format!("Proxy {srv} stayed enabled."),
                    format!("Switched off user proxy {srv}."),
                )
                .await
            }
            "net_dns_failure" => {
                let _ = self
                    .runner
                    .run("ipconfig.exe", &["/flushdns"], Duration::from_secs(8))
                    .await;
                let _ = self
                    .runner
                    .run("ipconfig.exe", &["/registerdns"], Duration::from_secs(8))
                    .await;
                // ipconfig exits 0 even when DNS stays broken; re-probe before reporting success.
                let (ok, log) = self.resolver_ok().await;
                if ok {
                    Ok("DNS cache flushed and name resolution recovered.".into())
                } else {
                    Err(format!("Names still do not resolve: {}.", log.join("; ")))
                }
            }
            "net_winsock_corrupt" => {
                let bkps = [BackupSpec::key(
                    WINSOCK_CATALOG,
                    RegView::Default,
                    "Before resetting Winsock",
                )];
                let (_, out) = self
                    .reg()
                    .run_with_backups(&bkps, || {
                        self.runner
                            .run("netsh.exe", &["winsock", "reset"], Duration::from_secs(30))
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                if out.success {
                    Ok("Winsock catalog reset. Restart Windows.".into())
                } else {
                    Err(format!(
                        "netsh winsock reset failed ({:?}): {}",
                        out.exit_code,
                        out.error_detail()
                    ))
                }
            }
            tcp_tuning::ISSUE_ID => tcp_tuning::fix_tcp_autotuning(&*self.runner).await,
            x if x.starts_with(routes::ISSUE_PREFIX) => {
                routes::fix_stale_route(&*self.runner, x).await
            }
            capi2::ISSUE_ID => {
                capi2::fix_capi2_cache(self.runner.clone(), self.auto_restart_services).await
            }
            _ => Err(format!("Unknown issue id: {id}")),
        }
    }
}
