use super::adapters::guid_slug;
use super::winsock::provider_is_missing_where;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_script, timed_out};
use crate::utils::test_tmp::TempDir;

// ---------------------------------------------------------------------------
// Constants, Real Command Fixtures & Mutation Helpers
// ---------------------------------------------------------------------------

/// Mock match patterns (specific patterns are registered before generic ones).
const PROBE: &str = "Resolve-DnsName";
const SERVER_PROBE: &str = "-Server '";
const CATALOG: &str = "Protocol_Catalog9";
const PHYSICAL: &str = "$_.AdminStatus";
const NRPT_QUERY: &str = "DnsPolicyConfig";
const TCPIP_QUERY: &str = r"Tcpip\Parameters\Interfaces";

const ETHERNET_GUID: &str = "{E9CE66A4-C563-4C8B-B099-1206C25056CE}";
const WLAN_GUID: &str = "{7D6A3B1C-0000-0000-0000-000000000001}";
const SECOND_ETH_GUID: &str = "{7D6A3B1C-0000-0000-0000-000000000002}";
const STATIC_IP_GUID: &str = "{11111111-2222-3333-4444-555555555555}";
const WLAN_OFF: &str = "{7D6A3B1C-0000-0000-0000-000000000001}|Disabled|Down|||WLAN\r\n";

const NRPT_RULE_GUID: &str = "{A1B2C3D4-1111-2222-3333-444444444444}";
const NRPT_CORP_GUID: &str = "{B2C3D4E5-1111-2222-3333-444444444444}";
const NRPT_DA_GUID: &str = "{C3D4E5F6-1111-2222-3333-444444444444}";

fn ethernet_no_dhcp_id() -> String {
    format!("net_no_dhcp_{}", guid_slug(ETHERNET_GUID))
}

fn ethernet_disabled_id() -> String {
    format!("net_adapter_disabled_{}", guid_slug(ETHERNET_GUID))
}

fn wlan_disabled_id() -> String {
    format!("net_adapter_disabled_{}", guid_slug(WLAN_GUID))
}

fn ethernet_dead_dns_id() -> String {
    format!("net_static_dns_dead_{}", guid_slug(ETHERNET_GUID))
}

fn nrpt_issue_id_for(subkey: &str) -> String {
    format!("net_nrpt_dead_{}", guid_slug(subkey))
}

/// Exact command string `MockCommandRunner::executed` records for `run_powershell`.
fn ps_cmd(script: &str) -> String {
    format!(
        "powershell -NoProfile -NonInteractive -Command {}",
        powershell_script(script)
    )
}

fn find_issue<'a>(issues: &'a [Issue], id: &str) -> &'a Issue {
    issues
        .iter()
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("expected issue '{id}', got {issues:?}"))
}

fn has_detail_line(issue: &Issue, expected: &str) -> bool {
    issue.technical_details.lines().any(|line| line == expected)
}

fn has_detail_prefix(issue: &Issue, prefix: &str) -> bool {
    issue
        .technical_details
        .lines()
        .any(|line| line.starts_with(prefix))
}

fn export_pos_for(executed: &[String], key: &str) -> Option<usize> {
    let prefix = format!("reg.exe export {key} ");
    executed.iter().position(|cmd| cmd.starts_with(&prefix))
}

fn backup_count(dir: &TempDir) -> usize {
    RegBackupManager::with_dir(dir.path().to_path_buf())
        .list_backups()
        .len()
}

fn ping_answers() -> CmdOutput {
    CmdOutput::ok("Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57")
}

fn ping_fails() -> CmdOutput {
    CmdOutput::failed(1, "")
}

fn reg_not_found() -> CmdOutput {
    CmdOutput::with_output(
        1,
        "",
        "ERROR: The system was unable to find the specified registry key or value.",
    )
}

fn reg_access_denied() -> CmdOutput {
    CmdOutput::failed(5, "Access is denied.")
}

/// Captured resolver probe for `dns.google`.
fn resolved() -> CmdOutput {
    CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_resolve_dns_google.bin"
    )))
}

/// Captured resolver probe for NXDOMAIN on German Windows (exit 1).
fn not_resolved() -> CmdOutput {
    CmdOutput::with_output(
        1,
        crate::utils::decode::decode_output(include_bytes!(
            "../../../tests/fixtures/console/powershell_resolve_dns_nxdomain_de.bin"
        )),
        "",
    )
}

/// Captured `Resolve-DnsName -Server` timeout on German Windows (exit 1).
fn server_timeout() -> CmdOutput {
    CmdOutput::with_output(
        1,
        crate::utils::decode::decode_output(include_bytes!(
            "../../../tests/fixtures/console/powershell_resolve_dns_server_timeout_de.bin"
        )),
        "",
    )
}

/// Captured `Resolve-DnsName -Server` response from a live DNS server.
fn server_answers() -> CmdOutput {
    CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_resolve_dns_server.bin"
    )))
}

/// Windows 11 `Resolve-DnsName` output for closed UDP port 53 (`WSAECONNRESET` 10054).
fn server_conn_reset() -> CmdOutput {
    CmdOutput::with_output(
        1,
        "FAILED|10054,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : Eine vorhandene Verbindung wurde vom Remotehost geschlossen\r\n",
        "",
    )
}

/// Captured `reg query` of [`WINSOCK_CATALOG`] with all subkeys.
fn real_catalog() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_winsock_catalog.bin"
    ))
}

fn catalog_with_item(entry: &str, edit: impl Fn(&str) -> String) -> String {
    const ITEM: &str = "    PackedCatalogItem    REG_BINARY    ";
    let suffix = format!("\\{entry}");
    let mut in_entry = false;
    real_catalog()
        .lines()
        .map(|line| {
            if line.starts_with("HKEY_") {
                in_entry = line.ends_with(&suffix);
            }
            match line.strip_prefix(ITEM) {
                Some(hex) if in_entry => format!("{ITEM}{}", edit(hex)),
                _ => line.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn catalog_naming(entry: &str, path: &str) -> String {
    catalog_with_item(entry, |hex| {
        let mut field = path.as_bytes().to_vec();
        field.resize(260, 0);
        let field: String = field.iter().map(|b| format!("{b:02X}")).collect();
        format!("{field}{}", &hex[field.len()..])
    })
}

fn catalog_without_entries() -> String {
    let mut keep = false;
    real_catalog()
        .lines()
        .filter(|line| {
            if line.starts_with("HKEY_") {
                keep =
                    !line.contains(r"\Catalog_Entries\") && !line.contains(r"\Catalog_Entries64\");
            }
            keep
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn providers_of(catalog: &str) -> Option<Vec<WinsockProvider>> {
    winsock_catalog_providers(&registry::parse_reg_query(catalog))
}

fn provider(path: &str, for_32_bit: bool) -> WinsockProvider {
    WinsockProvider {
        path: path.to_string(),
        for_32_bit,
    }
}

/// Captured [`ADAPTERS_SCRIPT`] output: one wired adapter, up, DHCP lease.
fn real_adapters() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_adapters.bin"
    ))
}

fn apipa_adapters() -> String {
    real_adapters().replace("192.168.1.10", "169.254.83.107")
}

fn switched_off_adapters() -> String {
    real_adapters().replace("|Up|Up|Enabled|192.168.1.10|", "|Disabled|Down|||")
}

/// Captured `reg query` of WinHTTP connections without a proxy.
fn real_winhttp_direct() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_winhttp_direct.bin"
    ))
}

fn winhttp_with_flags(flags: u32, server: &str, bypass: &str) -> String {
    let mut bytes = vec![0x18, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend(flags.to_le_bytes());
    for text in [server, bypass] {
        bytes.extend((text.len() as u32).to_le_bytes());
        bytes.extend(text.as_bytes());
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    real_winhttp_direct().replace("1800000000000000010000000000000000000000", &hex)
}

fn winhttp_with_proxy(server: &str, bypass: &str) -> String {
    winhttp_with_flags(3, server, bypass)
}

fn winhttp_value(reg_output: &str) -> Option<WinHttpProxy> {
    let keys = registry::parse_reg_query(reg_output);
    winhttp_proxy(&registry::find(&keys, WINHTTP_KEY, "WinHttpSettings")?.data)
}

/// Captured `reg query` of user Internet Settings without a proxy.
fn real_internet_settings() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_internet_settings.bin"
    ))
}

fn internet_settings_with_proxy(server: &str) -> String {
    real_internet_settings().replace(
        "    ProxyEnable    REG_DWORD    0x0\r\n",
        &format!(
            "    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    {server}\r\n"
        ),
    )
}

fn internet_settings_with_pac(url: &str) -> String {
    real_internet_settings().replace(
        "    ProxyEnable    REG_DWORD    0x0\r\n",
        &format!("    ProxyEnable    REG_DWORD    0x0\r\n    AutoConfigURL    REG_SZ    {url}\r\n"),
    )
}

fn internet_settings_with_proxy_and_pac(server: &str, url: &str) -> String {
    internet_settings_with_proxy(server).replace(
        "    ProxyEnable    REG_DWORD    0x1\r\n",
        &format!("    ProxyEnable    REG_DWORD    0x1\r\n    AutoConfigURL    REG_SZ    {url}\r\n"),
    )
}

/// Captured `reg query` of TCP/IP interfaces with no static DNS servers.
fn real_tcpip_interfaces() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_tcpip_interfaces.bin"
    ))
}

fn tcpip_with_static_dns(servers: &str) -> String {
    let key = r"Interfaces\{e9ce66a4-c563-4c8b-b099-1206c25056ce}";
    let real = real_tcpip_interfaces();
    let (head, tail) = real.split_at(real.find(key).unwrap());
    format!(
        "{head}{}",
        tail.replacen(
            "    NameServer    REG_SZ    \r\n",
            &format!("    NameServer    REG_SZ    {servers}\r\n"),
            1
        )
    )
}

fn nrpt_subkey_block(
    subkey: &str,
    name_multi_sz: &str,
    config_options: u32,
    generic_dns: Option<&str>,
    comment: Option<&str>,
) -> String {
    let mut lines = vec![
        format!(
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{subkey}"
        ),
        "    Version    REG_DWORD    0x2".to_string(),
        format!("    Name    REG_MULTI_SZ    {name_multi_sz}"),
        format!("    ConfigOptions    REG_DWORD    0x{config_options:x}"),
    ];
    if let Some(servers) = generic_dns {
        lines.push(format!("    GenericDNSServers    REG_SZ    {servers}"));
    }
    if let Some(comment) = comment {
        lines.push(format!("    Comment    REG_SZ    {comment}"));
    }
    lines.join("\r\n")
}

fn nrpt_query_output(blocks: &[String]) -> String {
    let mut out = String::from(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\r\n",
    );
    for block in blocks {
        out.push_str("\r\n");
        out.push_str(block);
        out.push_str("\r\n");
    }
    out
}

fn ncsi_reg_output(value: u32) -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet\r\n    {NCSI_ACTIVE_PROBING_VALUE}    REG_DWORD    0x{value:x}\r\n"
    )
}

fn static_ip_adapter_fixture() -> (String, String) {
    (
        format!("{STATIC_IP_GUID}|Up|Up|Disabled|192.168.1.50|Ethernet\r\n"),
        format!(
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{STATIC_IP_GUID}\r\n    NameServer    REG_SZ    10.0.0.53\r\n\r\n"
        ),
    )
}

// ---------------------------------------------------------------------------
// Reusable Scan Harness
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Net {
    Online,
    DnsDown,
    Offline,
}

struct ScanOutcome {
    issues: Vec<Issue>,
    not_checked: Vec<String>,
    progress: Vec<ModuleProgress>,
    executed: Vec<String>,
    probed_endpoints: Vec<String>,
}

impl ScanOutcome {
    fn has_step(&self, step: &str) -> bool {
        self.progress.iter().any(|p| p.current_step == step)
    }
}

struct ScanHarness {
    catalog: Option<CmdOutput>,
    catalog_timeout: bool,
    adapters: Option<CmdOutput>,
    nrpt: Option<CmdOutput>,
    tcpip: Option<CmdOutput>,
    ncsi: Option<CmdOutput>,
    reg_default: Option<CmdOutput>,
    server_probe: Option<CmdOutput>,
    resolver: Option<CmdOutput>,
    ping: Option<CmdOutput>,
    healthy_extras: bool,
    proxy_probe: Option<ProxyProbe>,
    auto_backup_registry: bool,
    prior_not_checked: Option<&'static str>,
}

impl ScanHarness {
    fn healthy() -> Self {
        Self {
            catalog: Some(CmdOutput::ok(real_catalog())),
            catalog_timeout: false,
            adapters: Some(CmdOutput::ok(real_adapters())),
            nrpt: None,
            tcpip: None,
            ncsi: None,
            reg_default: Some(CmdOutput::ok(real_internet_settings())),
            server_probe: None,
            resolver: Some(resolved()),
            ping: Some(ping_answers()),
            healthy_extras: true,
            proxy_probe: None,
            auto_backup_registry: true,
            prior_not_checked: None,
        }
    }

    fn with_net(net: Net) -> Self {
        match net {
            Net::Online => Self::healthy(),
            Net::DnsDown => Self {
                resolver: Some(not_resolved()),
                ping: Some(ping_answers()),
                ..Self::healthy()
            },
            Net::Offline => Self {
                resolver: Some(not_resolved()),
                ping: Some(ping_fails()),
                ..Self::healthy()
            },
        }
    }

    async fn run(self) -> ScanOutcome {
        let mock = MockCommandRunner::new();
        if self.catalog_timeout {
            mock.add_timeout(CATALOG, "reg.exe", Duration::from_secs(10));
        } else if let Some(out) = self.catalog {
            mock.add_response(CATALOG, out);
        }
        for (pattern, response) in [
            (PHYSICAL, self.adapters),
            (NRPT_QUERY, self.nrpt),
            (TCPIP_QUERY, self.tcpip),
            (NCSI_ACTIVE_PROBING_VALUE, self.ncsi),
            ("reg.exe", self.reg_default),
            (SERVER_PROBE, self.server_probe),
            (PROBE, self.resolver),
            ("ping.exe", self.ping),
        ] {
            if let Some(out) = response {
                mock.add_response(pattern, out);
            }
        }
        if self.healthy_extras {
            mock.add_response("Get-NetTCPSetting", CmdOutput::ok("3|Normal\r\n"));
            mock.add_response(
                "Get-NetRoute",
                CmdOutput::ok(r#"{"adapters":[],"interfaces":[],"routes":[]}"#),
            );
            mock.add_response("wevtutil.exe", CmdOutput::ok(""));
        }

        let probed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let probed_log = probed.clone();
        let inner_probe = self
            .proxy_probe
            .unwrap_or_else(|| Arc::new(|_: &str| Err("connection refused".to_string())));

        let module = NetworkModule::with_runner(Arc::new(mock.clone()))
            .backing_up_registry(self.auto_backup_registry)
            .with_proxy_probe(Arc::new(move |endpoint: &str| {
                probed_log.lock().unwrap().push(endpoint.to_string());
                inner_probe(endpoint)
            }));
        if let Some(note) = self.prior_not_checked {
            module.not_checked.push(note);
        }

        let (tx, mut rx) = tokio::sync::mpsc::channel(200);
        let issues = module.scan(Some(tx)).await.unwrap();
        let mut progress = Vec::new();
        while let Ok(item) = rx.try_recv() {
            progress.push(item);
        }

        ScanOutcome {
            issues,
            not_checked: module.not_checked(),
            progress,
            executed: mock.executed(),
            probed_endpoints: probed.lock().unwrap().clone(),
        }
    }
}

/// Verify `auto_backup_registry = false` drops the registry-backup step from `issue_id`.
async fn assert_backup_step_delta(issue_id: &str, make_harness: impl Fn(bool) -> ScanHarness) {
    let with_backup = make_harness(true).run().await;
    let without_backup = make_harness(false).run().await;
    assert_eq!(
        find_issue(&with_backup.issues, issue_id).fix_steps.len(),
        find_issue(&without_backup.issues, issue_id).fix_steps.len() + 1,
        "{issue_id}"
    );
}

// ---------------------------------------------------------------------------
// 1. DNS Probe Parsing, Resolver Scan/Repair & PowerShell Script Syntax
// ---------------------------------------------------------------------------

#[test]
fn dns_probe_parsers_handle_real_fixtures_and_errors() {
    for (name, output, expected) in [
        ("captured dns.google answer", resolved(), true),
        ("captured German NXDOMAIN", not_resolved(), false),
        ("empty ok output", CmdOutput::ok(""), false),
        (
            "non-zero exit with IP address",
            CmdOutput::with_output(1, "8.8.8.8", ""),
            false,
        ),
    ] {
        assert_eq!(dns_probe_resolved(&output), expected, "{name}");
    }

    let why = dns_probe_failure(&not_resolved());
    assert!(why.starts_with("DNS_ERROR_RCODE_NAME_ERROR: "), "{why}");
    assert_eq!(
        dns_probe_failure(&CmdOutput::failed(1, "boom\r\nmore")),
        "no address returned (exit code Some(1)) boom"
    );
}

#[tokio::test]
async fn resolver_scan_never_pins_public_server_and_detects_dns_failure() {
    let healthy = ScanHarness::healthy().run().await;
    assert!(!healthy.issues.iter().any(|i| i.id == "net_dns_failure"));
    let expected_script = dns_probe_script("dns.google");
    assert!(
        expected_script
            .split_whitespace()
            .all(|tok| tok != "-Server"),
        "resolver probe must not pin a server: {expected_script}"
    );
    assert!(healthy.executed.contains(&ps_cmd(&expected_script)));

    let broken = ScanHarness::with_net(Net::DnsDown).run().await;
    let issue = find_issue(&broken.issues, "net_dns_failure");
    assert_eq!(issue.severity, Severity::Critical);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.is_selected && !issue.advice_only && !issue.requires_reboot);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert_eq!(issue.fix_steps.len(), 3);
}

#[tokio::test]
async fn resolver_probe_not_run_is_not_checked_while_timeout_is_failure() {
    for probe in [
        Some(CmdOutput::failed(1, "")),
        Some(CmdOutput::with_output(0, "", "")),
        None,
    ] {
        let out = ScanHarness {
            resolver: probe,
            ..ScanHarness::healthy()
        }
        .run()
        .await;
        assert!(out.issues.is_empty(), "{:?}", out.issues);
        assert!(out.not_checked.iter().any(|n| n == RESOLVER_NOT_CHECKED));
        assert!(out.has_step("DNS name resolution not checked"));
    }

    let timeout_mock = MockCommandRunner::new();
    timeout_mock.add_timeout(PROBE, "powershell.exe", Duration::from_secs(20));
    let (state, log) = NetworkModule::with_runner(Arc::new(timeout_mock))
        .resolver_state()
        .await;
    assert_eq!(state, Some(false), "{log:?}");
}

#[tokio::test]
async fn dns_failure_repair_verifies_resolution_after_flush_and_register() {
    struct Case {
        name: &'static str,
        probe: CmdOutput,
        expect_ok: bool,
        expected_probes: &'static [&'static str],
    }
    for case in [
        Case {
            name: "restored",
            probe: resolved(),
            expect_ok: true,
            expected_probes: &DNS_PROBE_NAMES[..1],
        },
        Case {
            name: "still failing",
            probe: not_resolved(),
            expect_ok: false,
            expected_probes: DNS_PROBE_NAMES,
        },
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(PROBE, case.probe);
        mock.add_response("ipconfig.exe", CmdOutput::ok(""));

        let res = NetworkModule::with_runner(Arc::new(mock.clone()))
            .fix("net_dns_failure", None)
            .await;
        assert_eq!(res.is_ok(), case.expect_ok, "{}: {res:?}", case.name);

        let mut expected_cmds = vec![
            "ipconfig.exe /flushdns".to_string(),
            "ipconfig.exe /registerdns".to_string(),
        ];
        expected_cmds.extend(
            case.expected_probes
                .iter()
                .map(|host| ps_cmd(&dns_probe_script(host))),
        );
        assert_eq!(mock.executed(), expected_cmds, "{}", case.name);
    }
}

#[tokio::test]
async fn powershell_scripts_parse_cleanly() {
    for script in [
        server_probe_script("10.0.0.53"),
        reset_dns_script("{A'B}"),
        ADAPTERS_SCRIPT.to_string(),
        enable_adapter_script("{A'B}"),
        dns_probe_script("dns.google"),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "{script}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Winsock Catalog Parsing, Provider Checks, Scan & Repair
// ---------------------------------------------------------------------------

#[test]
fn winsock_catalog_parser_reads_real_fixture_bitness_and_rejects_invalid() {
    let providers = providers_of(&real_catalog()).unwrap();
    assert_eq!(providers.len(), 28, "{providers:?}");
    assert!(
        providers
            .iter()
            .all(|p| p.path == r"%SystemRoot%\system32\mswsock.dll")
    );
    assert_eq!(providers.iter().filter(|p| p.for_32_bit).count(), 14);
    assert!(!providers[0].for_32_bit && providers[27].for_32_bit);

    for (entry, path, for_32_bit) in [
        (
            r"Catalog_Entries64\000000000013",
            r"C:\VPN\lsp64.dll",
            false,
        ),
        (r"Catalog_Entries\000000000013", r"C:\VPN\lsp32.dll", true),
    ] {
        let parsed = providers_of(&catalog_naming(entry, path)).unwrap();
        assert_eq!(parsed.len(), 28);
        assert!(parsed.contains(&provider(path, for_32_bit)));
    }
    assert_eq!(providers_of(&catalog_without_entries()), Some(Vec::new()));

    for (name, raw) in [
        (
            "truncated hex",
            catalog_with_item(r"Catalog_Entries64\000000000001", |h| h[..14].to_string()),
        ),
        (
            "empty NUL path",
            catalog_with_item(r"Catalog_Entries\000000000002", |h| {
                format!("00{}", &h[2..])
            }),
        ),
        ("unrelated registry key", real_internet_settings()),
        ("empty output", String::new()),
    ] {
        assert_eq!(providers_of(&raw), None, "{name}");
    }
}

#[test]
fn winsock_provider_missing_checks_syswow64_and_is_gone() {
    for for_32_bit in [false, true] {
        assert!(!provider_is_missing(&provider(
            r"%SystemRoot%\system32\mswsock.dll",
            for_32_bit
        )));
        assert!(provider_is_missing(&provider(
            r"%SystemRoot%\system32\winmedic-uninstalled-lsp.dll",
            for_32_bit
        )));
        assert!(!provider_is_missing(&provider(
            r"%WINMEDIC_NO_SUCH_VAR%\lsp.dll",
            for_32_bit
        )));
    }

    let only_in_syswow64 = |path: &std::path::Path| {
        path.to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\syswow64\vendor32.dll")
    };
    let redirected = |for_32_bit| provider(r"%SystemRoot%\System32\vendor32.dll", for_32_bit);
    assert!(!provider_is_missing_where(
        &redirected(true),
        &only_in_syswow64
    ));
    assert!(provider_is_missing_where(
        &redirected(false),
        &only_in_syswow64
    ));

    let elsewhere = provider(r"C:\Program Files (x86)\Vendor\lsp32.dll", true);
    assert!(provider_is_missing_where(&elsewhere, &|_| false));
    assert!(!provider_is_missing_where(&elsewhere, &|_| true));

    let dir = TempDir::new("winsock_is_gone");
    let present = dir.write_file("present_lsp.dll", b"dll");
    let absent = dir.path().join("absent_lsp.dll");
    let unreadable = format!(r"{}\bad<>name?.dll", dir.path().display());
    for (name, path, expected_missing) in [
        ("existing", present.to_string_lossy().into_owned(), false),
        ("absent", absent.to_string_lossy().into_owned(), true),
        ("unreadable fails safe", unreadable, false),
    ] {
        assert_eq!(
            provider_is_missing(&provider(&path, false)),
            expected_missing,
            "{name}"
        );
    }
}

#[tokio::test]
async fn winsock_scan_outcomes() {
    #[derive(Clone, Copy)]
    enum Expect {
        Healthy,
        Finding(Option<&'static str>),
        NotChecked(Option<&'static str>),
    }
    let gone_dll = r"C:\Program Files\GoneVPN\gone_lsp.dll";
    let truncated = catalog_with_item(r"Catalog_Entries64\000000000001", |h| h[..14].to_string());
    for (name, catalog, expect) in [
        (
            "healthy fixture",
            CmdOutput::ok(real_catalog()),
            Expect::Healthy,
        ),
        (
            "dangling LSP",
            CmdOutput::ok(catalog_naming(r"Catalog_Entries64\000000000001", gone_dll)),
            Expect::Finding(Some(gone_dll)),
        ),
        (
            "empty catalog",
            CmdOutput::ok(catalog_without_entries()),
            Expect::Finding(None),
        ),
        ("empty output", CmdOutput::ok(""), Expect::NotChecked(None)),
        (
            "truncated hex",
            CmdOutput::ok(truncated),
            Expect::NotChecked(None),
        ),
        (
            "missing key",
            reg_not_found(),
            Expect::NotChecked(Some("Winsock catalog not checked")),
        ),
    ] {
        let out = ScanHarness {
            catalog: Some(catalog),
            ..ScanHarness::healthy()
        }
        .run()
        .await;
        let found = out.issues.iter().find(|i| i.id == "net_winsock_corrupt");
        let unchecked = out.not_checked.iter().any(|n| n == WINSOCK_NOT_CHECKED);
        match expect {
            Expect::Healthy => assert!(found.is_none() && !unchecked, "{name}"),
            Expect::Finding(detail) => {
                let issue = found.unwrap_or_else(|| panic!("{name}: expected finding"));
                assert!(
                    !unchecked && !issue.is_selected && issue.requires_reboot,
                    "{name}"
                );
                assert_eq!(issue.severity, Severity::Warning, "{name}");
                assert_eq!(issue.risk_score, RiskScore::High, "{name}");
                assert_eq!(issue.benefit, Some(RepairBenefit::Internet), "{name}");
                if let Some(line) = detail {
                    assert!(has_detail_line(issue, line), "{name}");
                }
            }
            Expect::NotChecked(step) => {
                assert!(
                    found.is_none() && unchecked,
                    "{name}: {:?}",
                    out.not_checked
                );
                if let Some(step) = step {
                    assert!(out.has_step(step), "{name}");
                }
            }
        }
    }

    let damaged = catalog_naming(r"Catalog_Entries64\000000000001", gone_dll);
    assert_backup_step_delta("net_winsock_corrupt", |backup| ScanHarness {
        catalog: Some(CmdOutput::ok(damaged.clone())),
        auto_backup_registry: backup,
        ..ScanHarness::healthy()
    })
    .await;
}

#[tokio::test]
async fn winsock_repair_outcomes() {
    #[derive(Clone, Copy)]
    enum Outcome {
        OkBackedUp,
        BackupAborted,
        BackupSkipped,
        ResetRefused,
    }
    for (name, outcome) in [
        ("ok", Outcome::OkBackedUp),
        ("backup_fail", Outcome::BackupAborted),
        ("no_backup", Outcome::BackupSkipped),
        ("refused", Outcome::ResetRefused),
    ] {
        let backups = TempDir::new(&format!("net_winsock_{name}"));
        let export = match outcome {
            Outcome::BackupAborted => CmdOutput::with_output(1, "", "FEHLER"),
            Outcome::BackupSkipped => CmdOutput::with_output(1, "", "must not run"),
            _ => CmdOutput::ok(""),
        };
        let netsh = if matches!(outcome, Outcome::ResetRefused) {
            CmdOutput::with_output(1, "", "denied")
        } else {
            CmdOutput::ok("")
        };

        let mock = MockCommandRunner::new();
        if export.success {
            mock.add_written_file("reg.exe export", 2, "(exported winsock catalog)");
        }
        mock.add_response("reg.exe export", export);
        mock.add_response("netsh.exe", netsh);

        let res = NetworkModule::with_runner(Arc::new(mock.clone()))
            .with_backup_dir(backups.path().to_path_buf())
            .backing_up_registry(!matches!(outcome, Outcome::BackupSkipped))
            .fix("net_winsock_corrupt", None)
            .await;

        let executed = mock.executed();
        let export_pos = export_pos_for(&executed, WINSOCK_CATALOG);
        let reset_pos = executed.iter().position(|c| c == "netsh.exe winsock reset");
        match outcome {
            Outcome::OkBackedUp => {
                assert!(res.is_ok(), "{res:?}");
                assert!(export_pos.unwrap() < reset_pos.unwrap() && executed.len() == 2);
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::BackupAborted => {
                assert!(res.is_err() && export_pos.is_some() && reset_pos.is_none());
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::BackupSkipped => {
                assert!(res.is_ok(), "{res:?}");
                assert_eq!(executed, ["netsh.exe winsock reset"]);
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::ResetRefused => {
                assert!(res.is_err() && export_pos.unwrap() < reset_pos.unwrap());
                assert_eq!(backup_count(&backups), 1);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Physical Adapters, DHCP (APIPA), Switched-Off & Colliding Names
// ---------------------------------------------------------------------------

#[test]
fn adapter_parsers_read_real_fixture_and_dhcp_failure_rules() {
    let adapters = parse_adapters(&real_adapters());
    assert_eq!(
        adapters,
        vec![AdapterIpv4 {
            name: "Ethernet".to_string(),
            dhcp: true,
            addresses: vec!["192.168.1.10".to_string()],
        }]
    );
    assert!(!adapters[0].dhcp_failed());
    assert!(parse_adapters(&apipa_adapters())[0].dhcp_failed());

    let physical = parse_physical_adapters(&real_adapters());
    assert_eq!(
        physical,
        vec![PhysicalAdapter {
            guid: ETHERNET_GUID.to_string(),
            status: "Up".to_string(),
            admin_status: "Up".to_string(),
            dhcp: true,
            addresses: vec!["192.168.1.10".to_string()],
            name: "Ethernet".to_string(),
        }]
    );
    assert!(!physical[0].switched_off());

    let off = parse_physical_adapters(&switched_off_adapters());
    assert!(off[0].switched_off() && !off[0].dhcp && off[0].addresses.is_empty());
    assert!(parse_adapters(&switched_off_adapters()).is_empty());
    assert!(parse_physical_adapters("Ethernet|Enabled|192.168.1.10").is_empty());

    for (name, suffix, expected_failed) in [
        ("static 169.254", "Disabled|169.254.10.20|Ethernet 2", false),
        (
            "mixed APIPA + lease",
            "Enabled|169.254.1.1,192.168.1.20|WLAN",
            false,
        ),
        ("no addresses", "Enabled||WLAN", false),
        (
            "pipe in name with APIPA",
            "Enabled|169.254.1.1|LAN | Dock",
            true,
        ),
    ] {
        let parsed = parse_adapters(&format!("{{A}}|Up|Up|{suffix}")).remove(0);
        assert_eq!(parsed.dhcp_failed(), expected_failed, "{name}");
    }

    let odd_phys = parse_physical_adapters("{A}|Up|Up|Enabled|169.254.1.1|LAN | Dock").remove(0);
    assert_eq!(odd_phys.name, "LAN | Dock");
    assert!(odd_phys.dhcp_failed());
    assert_eq!(no_dhcp_issue_id(&odd_phys), "net_no_dhcp_a");
    assert_eq!(
        parse_physical_adapters("{A}|Disabled|Down|||LAN | Dock")[0].name,
        "LAN | Dock"
    );
}

#[tokio::test]
async fn colliding_adapter_names_get_distinct_ids_and_target_exact_guid() {
    let lines = format!(
        "{ETHERNET_GUID}|Up|Up|Enabled|192.168.1.10|Ethernet 2\r\n\
         {SECOND_ETH_GUID}|Up|Up|Enabled|169.254.7.7|Ethernet-2\r\n"
    );
    let phys = parse_physical_adapters(&lines);
    assert_ne!(no_dhcp_issue_id(&phys[0]), no_dhcp_issue_id(&phys[1]));
    assert_ne!(
        adapter_off_issue_id(&phys[0]),
        adapter_off_issue_id(&phys[1])
    );
    assert_ne!(dead_dns_issue_id(&phys[0]), dead_dns_issue_id(&phys[1]));

    let cjk = parse_physical_adapters(
        "{11111111-1111-1111-1111-111111111111}|Disabled|Down|||以太网\r\n\
         {22222222-2222-2222-2222-222222222222}|Disabled|Down|||无线网\r\n",
    );
    assert_ne!(adapter_off_issue_id(&cjk[0]), adapter_off_issue_id(&cjk[1]));

    let before = format!(
        "{ETHERNET_GUID}|Up|Up|Enabled|192.168.1.10|Ethernet 2\r\n\
         {SECOND_ETH_GUID}|Disabled|Down|||Ethernet-2\r\n"
    );
    let after = format!(
        "{ETHERNET_GUID}|Up|Up|Enabled|192.168.1.10|Ethernet 2\r\n\
         {SECOND_ETH_GUID}|Up|Up|Enabled|192.168.1.20|Ethernet-2\r\n"
    );
    let mock = enable_adapter_mock(before, CmdOutput::ok(""), after);
    let id = format!("net_adapter_disabled_{}", guid_slug(SECOND_ETH_GUID));
    NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix(&id, None)
        .await
        .unwrap();

    assert_eq!(
        mock.executed(),
        [
            ps_cmd(ADAPTERS_SCRIPT),
            ps_cmd(&enable_adapter_script(SECOND_ETH_GUID)),
            ps_cmd(ADAPTERS_SCRIPT),
        ]
    );
}

#[tokio::test]
async fn adapter_scan_matrix() {
    let bridged = format!(
        "{}{WLAN_OFF}",
        real_adapters().replace("|Enabled|192.168.1.10|", "|||")
    );
    assert!(!parse_adapters(&bridged)[0].has_usable_address());

    enum Expected {
        Healthy,
        OfflineAdvice {
            not_checked: bool,
            step: Option<&'static str>,
        },
        Issue(String, Severity, bool, Option<&'static str>),
    }
    let second_apipa = format!(
        "{}{SECOND_ETH_GUID}|Up|Up|Enabled|169.254.7.7|Ethernet 2\r\n",
        real_adapters()
    );
    let second_apipa_id = format!("net_no_dhcp_{}", guid_slug(SECOND_ETH_GUID));
    let second_wlan = format!("{}{WLAN_OFF}", real_adapters());
    let adapters_cmd = ps_cmd(ADAPTERS_SCRIPT);

    for (name, adapters, net, expected) in [
        (
            "healthy",
            CmdOutput::ok(real_adapters()),
            Net::Online,
            Expected::Healthy,
        ),
        (
            "offline APIPA",
            CmdOutput::ok(apipa_adapters()),
            Net::Offline,
            Expected::Issue(
                ethernet_no_dhcp_id(),
                Severity::Warning,
                true,
                Some("IPv4: 169.254.83.107"),
            ),
        ),
        (
            "offline healthy keeps advice warning",
            CmdOutput::ok(real_adapters()),
            Net::Offline,
            Expected::OfflineAdvice {
                not_checked: false,
                step: None,
            },
        ),
        (
            "online second APIPA",
            CmdOutput::ok(second_apipa),
            Net::Online,
            Expected::Issue(second_apipa_id, Severity::Info, false, None),
        ),
        (
            "offline switched-off",
            CmdOutput::ok(switched_off_adapters()),
            Net::Offline,
            Expected::Issue(ethernet_disabled_id(), Severity::Warning, true, None),
        ),
        (
            "online second switched-off",
            CmdOutput::ok(second_wlan),
            Net::Online,
            Expected::Issue(wlan_disabled_id(), Severity::Info, false, None),
        ),
        (
            "bridged DNS working",
            CmdOutput::ok(bridged.clone()),
            Net::Online,
            Expected::Issue(wlan_disabled_id(), Severity::Info, false, None),
        ),
        (
            "bridged IP reachable",
            CmdOutput::ok(bridged.clone()),
            Net::DnsDown,
            Expected::Issue(wlan_disabled_id(), Severity::Info, false, None),
        ),
        (
            "bridged offline",
            CmdOutput::ok(bridged),
            Net::Offline,
            Expected::Issue(wlan_disabled_id(), Severity::Warning, true, None),
        ),
        (
            "adapter query failed",
            CmdOutput::failed(1, "Access denied"),
            Net::Offline,
            Expected::OfflineAdvice {
                not_checked: true,
                step: Some("The network adapters could not be read"),
            },
        ),
    ] {
        let out = ScanHarness {
            adapters: Some(adapters),
            ..ScanHarness::with_net(net)
        }
        .run()
        .await;

        // Addresses and disabled state come from one PowerShell start (#282).
        let queries = out.executed.iter().filter(|c| **c == adapters_cmd).count();
        assert_eq!(queries, 1, "{name}: {:?}", out.executed);

        let no_adapter_issues = !out
            .issues
            .iter()
            .any(|i| i.id.starts_with("net_no_dhcp_") || i.id.starts_with("net_adapter_disabled_"));
        let unchecked = out.not_checked.iter().any(|n| n == ADAPTERS_NOT_CHECKED);
        match expected {
            Expected::Healthy => {
                assert!(no_adapter_issues && !unchecked, "{name}");
                assert!(!out.issues.iter().any(|i| i.id == "net_offline_warning"));
            }
            Expected::OfflineAdvice { not_checked, step } => {
                assert!(no_adapter_issues && unchecked == not_checked, "{name}");
                let offline = find_issue(&out.issues, "net_offline_warning");
                assert!(offline.advice_only && !offline.is_selected, "{name}");
                if let Some(step) = step {
                    assert!(out.has_step(step), "{name}");
                }
            }
            Expected::Issue(id, severity, selected, detail) => {
                let found = find_issue(&out.issues, &id);
                assert_eq!(found.severity, severity, "{name}");
                assert_eq!(found.is_selected, selected, "{name}");
                assert_eq!(found.benefit, Some(RepairBenefit::Internet), "{name}");
                assert!(!out.issues.iter().any(|i| i.id == "net_offline_warning"));
                assert!(!unchecked, "{name}");
                if let Some(line) = detail {
                    assert!(has_detail_line(found, line), "{name}");
                }
            }
        }
    }
}

fn renew_mock(before: String, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(before));
    mock.add_response("ipconfig.exe", CmdOutput::ok(""));
    mock.add_response_after("ipconfig.exe", PHYSICAL, CmdOutput::ok(after));
    mock
}

fn enable_adapter_mock(before: String, enable: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(before));
    mock.add_response("Enable-NetAdapter", enable);
    mock.add_response_after("Enable-NetAdapter", PHYSICAL, CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn adapter_and_offline_repairs_verify_readback() {
    struct AdapterFixCase {
        name: &'static str,
        issue_id: String,
        mock: MockCommandRunner,
        expect_ok: bool,
        expected_cmds: Vec<String>,
    }
    let renew_cmds = vec![
        ps_cmd(ADAPTERS_SCRIPT),
        "ipconfig.exe /renew Ethernet".to_string(),
        ps_cmd(ADAPTERS_SCRIPT),
    ];
    let enable_cmds = vec![
        ps_cmd(ADAPTERS_SCRIPT),
        ps_cmd(&enable_adapter_script(ETHERNET_GUID)),
        ps_cmd(ADAPTERS_SCRIPT),
    ];

    for case in [
        AdapterFixCase {
            name: "DHCP renew ok",
            issue_id: ethernet_no_dhcp_id(),
            mock: renew_mock(apipa_adapters(), real_adapters()),
            expect_ok: true,
            expected_cmds: renew_cmds.clone(),
        },
        AdapterFixCase {
            name: "DHCP renew APIPA persists",
            issue_id: ethernet_no_dhcp_id(),
            mock: renew_mock(apipa_adapters(), apipa_adapters()),
            expect_ok: false,
            expected_cmds: renew_cmds,
        },
        AdapterFixCase {
            name: "enable adapter ok",
            issue_id: ethernet_disabled_id(),
            mock: enable_adapter_mock(switched_off_adapters(), CmdOutput::ok(""), real_adapters()),
            expect_ok: true,
            expected_cmds: enable_cmds.clone(),
        },
        AdapterFixCase {
            name: "enable adapter refused",
            issue_id: ethernet_disabled_id(),
            mock: enable_adapter_mock(
                switched_off_adapters(),
                CmdOutput::with_output(1, "", "Zugriff verweigert"),
                switched_off_adapters(),
            ),
            expect_ok: false,
            expected_cmds: enable_cmds,
        },
        AdapterFixCase {
            name: "offline advice never repaired",
            issue_id: "net_offline_warning".to_string(),
            mock: MockCommandRunner::with_default_success(),
            expect_ok: false,
            expected_cmds: Vec::new(),
        },
    ] {
        let res = NetworkModule::with_runner(Arc::new(case.mock.clone()))
            .fix(&case.issue_id, None)
            .await;
        assert_eq!(res.is_ok(), case.expect_ok, "{}: {res:?}", case.name);
        assert_eq!(case.mock.executed(), case.expected_cmds, "{}", case.name);
    }
}

// ---------------------------------------------------------------------------
// 4. Static DNS Servers (Detection, Static-IP Guard & Reset Repair)
// ---------------------------------------------------------------------------

#[test]
fn static_dns_parsers_and_server_timeout_classification() {
    let keys = |text: String| registry::parse_reg_query(&text);
    assert!(static_dns_servers(&keys(real_tcpip_interfaces()), ETHERNET_GUID).is_empty());
    let two = keys(tcpip_with_static_dns("10.0.0.53,10.0.0.54"));
    assert_eq!(
        static_dns_servers(&two, ETHERNET_GUID),
        ["10.0.0.53", "10.0.0.54"]
    );
    assert!(static_dns_servers(&two, "{185843A9-23F8-4934-A3C7-D269404861F5}").is_empty());

    let failed = |code: &str| {
        CmdOutput::with_output(
            1,
            format!(
                "FAILED|{code},Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : err\r\n"
            ),
            "",
        )
    };
    for (name, output, expected) in [
        ("captured ERROR_TIMEOUT", server_timeout(), true),
        ("WSAECONNRESET 10054", server_conn_reset(), true),
        ("WSAECONNREFUSED 10061", failed("10061"), true),
        ("WSAEHOSTUNREACH 10065", failed("10065"), true),
        ("live DNS answer", server_answers(), false),
        ("NXDOMAIN", not_resolved(), false),
        ("REFUSED", failed("DNS_ERROR_RCODE_REFUSED"), false),
        ("SERVFAIL", failed("DNS_ERROR_RCODE_SERVER_FAILURE"), false),
        ("no FAILED line", CmdOutput::failed(1, ""), false),
    ] {
        assert_eq!(server_timed_out(&output), expected, "{name}");
    }
}

#[tokio::test]
async fn static_dns_scan_matrix() {
    let (static_adapters, static_tcpip) = static_ip_adapter_fixture();
    enum Expect {
        None,
        Selected(&'static str, Option<&'static str>),
        AdviceOnly(String),
    }
    struct Case {
        name: &'static str,
        adapters: String,
        tcpip: String,
        net: Net,
        probe: CmdOutput,
        probed: &'static [&'static str],
        expect: Expect,
    }
    let eth = real_adapters();

    for case in [
        Case {
            name: "two dead servers",
            adapters: eth.clone(),
            tcpip: tcpip_with_static_dns("10.0.0.53,10.0.0.54"),
            net: Net::DnsDown,
            probe: server_timeout(),
            probed: &["10.0.0.53", "10.0.0.54"],
            expect: Expect::Selected("NameServer: 10.0.0.53,10.0.0.54", None),
        },
        Case {
            name: "dead loopback 10054",
            adapters: eth.clone(),
            tcpip: tcpip_with_static_dns("127.0.0.1"),
            net: Net::DnsDown,
            probe: server_conn_reset(),
            probed: &["127.0.0.1"],
            expect: Expect::Selected("NameServer: 127.0.0.1", Some("127.0.0.1: 10054:")),
        },
        Case {
            name: "answering server",
            adapters: eth.clone(),
            tcpip: tcpip_with_static_dns("1.1.1.1"),
            net: Net::DnsDown,
            probe: server_answers(),
            probed: &["1.1.1.1"],
            expect: Expect::None,
        },
        Case {
            name: "offline not judged",
            adapters: eth.clone(),
            tcpip: tcpip_with_static_dns("1.1.1.1"),
            net: Net::Offline,
            probe: server_timeout(),
            probed: &["1.1.1.1"],
            expect: Expect::None,
        },
        Case {
            name: "names resolve not probed (#256)",
            adapters: eth,
            tcpip: tcpip_with_static_dns("10.0.0.53,10.0.0.54"),
            net: Net::Online,
            probe: server_timeout(),
            probed: &[],
            expect: Expect::None,
        },
        Case {
            name: "static-IP advice-only",
            adapters: static_adapters,
            tcpip: static_tcpip,
            net: Net::DnsDown,
            probe: server_timeout(),
            probed: &["10.0.0.53"],
            expect: Expect::AdviceOnly(format!(
                "net_static_dns_dead_{}",
                guid_slug(STATIC_IP_GUID)
            )),
        },
    ] {
        let out = ScanHarness {
            adapters: Some(CmdOutput::ok(case.adapters)),
            tcpip: Some(CmdOutput::ok(case.tcpip)),
            server_probe: Some(case.probe),
            ..ScanHarness::with_net(case.net)
        }
        .run()
        .await;

        let probed: Vec<String> = out
            .executed
            .iter()
            .filter(|c| c.contains(SERVER_PROBE))
            .cloned()
            .collect();
        let expected_probes: Vec<String> = case
            .probed
            .iter()
            .map(|srv| ps_cmd(&server_probe_script(srv)))
            .collect();
        assert_eq!(probed, expected_probes, "{}", case.name);

        match case.expect {
            Expect::None => assert!(
                !out.issues
                    .iter()
                    .any(|i| i.id.starts_with("net_static_dns_dead_")),
                "{}: {:?}",
                case.name,
                out.issues
            ),
            Expect::Selected(line, prefix) => {
                let issue = find_issue(&out.issues, &ethernet_dead_dns_id());
                assert!(issue.is_selected && !issue.advice_only, "{}", case.name);
                assert_eq!(
                    issue.benefit,
                    Some(RepairBenefit::Internet),
                    "{}",
                    case.name
                );
                assert!(!out.issues.iter().any(|i| i.id == "net_dns_failure"));
                assert!(has_detail_line(issue, line), "{}", case.name);
                if let Some(p) = prefix {
                    assert!(has_detail_prefix(issue, p), "{}", case.name);
                }
            }
            Expect::AdviceOnly(id) => {
                let issue = find_issue(&out.issues, &id);
                assert!(issue.advice_only && !issue.is_selected, "{}", case.name);
                assert!(has_detail_line(issue, "EnableDHCP: 0"), "{}", case.name);
                assert!(!out.issues.iter().any(|i| i.id == "net_dns_failure"));
            }
        }
    }
}

fn dns_reset_mock(
    adapters: String,
    before_tcpip: String,
    export: CmdOutput,
    after_tcpip: String,
    initial_resolver: CmdOutput,
) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(adapters));
    mock.add_response("reg.exe query", CmdOutput::ok(before_tcpip));
    mock.add_response_after(
        "ResetServerAddresses",
        "reg.exe query",
        CmdOutput::ok(after_tcpip),
    );
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("ResetServerAddresses", CmdOutput::ok(""));
    mock.add_response(PROBE, initial_resolver);
    mock.add_response_after("ResetServerAddresses", PROBE, resolved());
    mock
}

#[tokio::test]
async fn static_dns_repair_outcomes() {
    #[derive(Clone, Copy)]
    enum Outcome {
        OkBackedUp,
        BackupAborted,
        Ipv6BackupAborted,
        ReadbackStays,
        AlreadyResolvesNoOp,
        StaticIpRefused,
    }
    let (static_adapters, static_tcpip) = static_ip_adapter_fixture();

    for (name, outcome) in [
        ("ok", Outcome::OkBackedUp),
        ("backup_fail", Outcome::BackupAborted),
        ("ipv6_backup_fail", Outcome::Ipv6BackupAborted),
        ("readback_stays", Outcome::ReadbackStays),
        ("already_resolves", Outcome::AlreadyResolvesNoOp),
        ("static_ip_refused", Outcome::StaticIpRefused),
    ] {
        let backups = TempDir::new(&format!("net_dnsreset_{name}"));
        let (issue_id, guid, mock) = match outcome {
            Outcome::StaticIpRefused => (
                format!("net_static_dns_dead_{}", guid_slug(STATIC_IP_GUID)),
                STATIC_IP_GUID,
                dns_reset_mock(
                    static_adapters.clone(),
                    static_tcpip.clone(),
                    CmdOutput::ok(""),
                    real_tcpip_interfaces(),
                    not_resolved(),
                ),
            ),
            _ => (
                ethernet_dead_dns_id(),
                ETHERNET_GUID,
                dns_reset_mock(
                    real_adapters(),
                    tcpip_with_static_dns("10.0.0.53"),
                    if matches!(outcome, Outcome::BackupAborted) {
                        CmdOutput::with_output(1, "", "FEHLER")
                    } else {
                        CmdOutput::ok("")
                    },
                    if matches!(outcome, Outcome::ReadbackStays) {
                        tcpip_with_static_dns("10.0.0.53")
                    } else {
                        real_tcpip_interfaces()
                    },
                    if matches!(outcome, Outcome::AlreadyResolvesNoOp) {
                        resolved()
                    } else {
                        not_resolved()
                    },
                ),
            ),
        };

        if matches!(outcome, Outcome::Ipv6BackupAborted) {
            // The interface has IPv6 servers of its own; only their export fails.
            mock.on_command(|program, args| {
                let key = args.get(1).filter(|key| key.contains(r"\Tcpip6\"))?;
                match (program, args[0]) {
                    ("reg.exe", "query") => Some(Ok(CmdOutput::ok(format!(
                        "{}\r\n    NameServer    REG_SZ    2001:db8::53\r\n\r\n",
                        key.replacen("HKLM", "HKEY_LOCAL_MACHINE", 1)
                    )))),
                    ("reg.exe", "export") => Some(Ok(CmdOutput::with_output(1, "", "FEHLER"))),
                    _ => None,
                }
            });
        }

        let res = NetworkModule::with_runner(Arc::new(mock.clone()))
            .with_backup_dir(backups.path().to_path_buf())
            .fix(&issue_id, None)
            .await;

        let executed = mock.executed();
        let export_pos = export_pos_for(&executed, &format!(r"{TCPIP_INTERFACES_KEY}\{guid}"));
        let reset_cmd = ps_cmd(&reset_dns_script(guid));
        let reset_pos = executed.iter().position(|c| c == &reset_cmd);
        match outcome {
            Outcome::OkBackedUp => {
                assert!(res.is_ok(), "{res:?}");
                assert!(export_pos.unwrap() < reset_pos.unwrap());
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::BackupAborted => {
                assert!(res.is_err() && export_pos.is_some() && reset_pos.is_none());
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::Ipv6BackupAborted => {
                assert!(res.is_err() && export_pos.is_some() && reset_pos.is_none());
            }
            Outcome::ReadbackStays => {
                assert!(res.is_err() && export_pos.unwrap() < reset_pos.unwrap());
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::AlreadyResolvesNoOp => {
                assert!(res.is_ok() && export_pos.is_none() && reset_pos.is_none());
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::StaticIpRefused => {
                assert!(res.is_err() && export_pos.is_none() && reset_pos.is_none());
                assert_eq!(backup_count(&backups), 0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. WinHTTP Proxy, User Proxy & PAC (`AutoConfigURL`)
// ---------------------------------------------------------------------------

#[test]
fn winhttp_registry_parser_reads_fixture_flags_and_restore_commands() {
    let keys = registry::parse_reg_query(&real_winhttp_direct());
    assert!(registry::find(&keys, WINHTTP_KEY, "WinHttpSettings").is_some());
    assert_eq!(winhttp_value(&real_winhttp_direct()), None);
    // flags = 1 (PROXY_TYPE_DIRECT) with a stale leftover string must be ignored.
    assert_eq!(
        winhttp_value(&winhttp_with_flags(1, "stale.corp:8080", "<local>")),
        None
    );

    struct WinHttpCase {
        name: &'static str,
        server: &'static str,
        bypass_in: &'static str,
        expected_bypass: Option<&'static str>,
        expected_cmd: &'static str,
    }
    for case in [
        WinHttpCase {
            name: "proxy with bypass",
            server: "proxy.corp:8080",
            bypass_in: "<local>",
            expected_bypass: Some("<local>"),
            expected_cmd: "netsh winhttp set proxy proxy-server=\"proxy.corp:8080\" bypass-list=\"<local>\"",
        },
        WinHttpCase {
            name: "bare proxy without bypass",
            server: "127.0.0.1:8888",
            bypass_in: "",
            expected_bypass: None,
            expected_cmd: "netsh winhttp set proxy proxy-server=\"127.0.0.1:8888\"",
        },
    ] {
        let proxy = winhttp_value(&winhttp_with_proxy(case.server, case.bypass_in)).unwrap();
        assert_eq!(proxy.server, case.server, "{}", case.name);
        assert_eq!(
            proxy.bypass.as_deref(),
            case.expected_bypass,
            "{}",
            case.name
        );
        assert_eq!(proxy.restore_command(), case.expected_cmd, "{}", case.name);
    }
}

#[test]
fn proxy_and_pac_endpoint_parsers_and_loopback_classification() {
    let proxy_cases: &[(&str, &[&str], bool)] = &[
        ("proxy:8080", &["proxy:8080"], false),
        ("http://proxy/", &["proxy:80"], false),
        ("HTTP://proxy:8080/", &["proxy:8080"], false),
        ("HTTPS://proxy/", &["proxy:80"], false),
        ("[::1]", &["[::1]:80"], true),
        ("[::1]:8080", &["[::1]:8080"], true),
        ("HTTP://[::1]:8080", &["[::1]:8080"], true),
        ("127.0.0.1:8888", &["127.0.0.1:8888"], true),
        (
            "http=localhost:8080;https=[::1]:8080",
            &["localhost:8080", "[::1]:8080"],
            true,
        ),
        (
            "http=127.0.0.1:8080;https=proxy.corp:8080",
            &["127.0.0.1:8080", "proxy.corp:8080"],
            false,
        ),
        ("192.168.1.5:3128", &["192.168.1.5:3128"], false),
        ("http=a:3128;https=b:8443", &["a:3128", "b:8443"], false),
        ("http=a:3128;https=a:3128", &["a:3128"], false),
        (";", &[], false),
        ("прокси:8080", &["прокси:8080"], false),
        ("proxy-ü.local:8080", &["proxy-ü.local:8080"], false),
    ];
    for &(input, expected_endpoints, expected_local) in proxy_cases {
        assert_eq!(proxy_endpoints(input), expected_endpoints, "{input}");
        assert_eq!(proxy_is_on_this_pc(input), expected_local, "{input}");
    }

    let pac_cases: &[(&str, Option<&str>, bool)] = &[
        (
            "http://127.0.0.1:8888/proxy.pac",
            Some("127.0.0.1:8888"),
            true,
        ),
        ("http://localhost/wpad.dat", Some("localhost:80"), true),
        (
            "https://pac.corp.example/proxy.pac",
            Some("pac.corp.example:443"),
            false,
        ),
        (
            "HTTPS://pac.corp.example:8443/proxy.pac?v=1",
            Some("pac.corp.example:8443"),
            false,
        ),
        ("http://[::1]:8080/pac", Some("[::1]:8080"), true),
        ("https://[::1]/pac", Some("[::1]:443"), true),
        (
            "http://user:pass@proxy.corp:3128/pac",
            Some("proxy.corp:3128"),
            false,
        ),
        ("file:///C:/proxy.pac", None, false),
        ("file://Ü/proxy.pac", None, false),
        ("прокси://host/pac", None, false),
        ("", None, false),
    ];
    for &(url, expected_endpoint, expected_local) in pac_cases {
        assert_eq!(pac_url_endpoint(url).as_deref(), expected_endpoint, "{url}");
        assert_eq!(pac_url_is_on_this_pc(url), expected_local, "{url}");
    }
}

#[test]
fn real_proxy_probe_distinguishes_open_and_closed_loopback_port() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().to_string();
    assert_eq!(real_proxy_probe()(&open), Ok(()));
    drop(listener);
    assert!(real_proxy_probe()(&open).is_err());
}

#[tokio::test]
async fn proxy_and_pac_scan_matrix() {
    enum Expect {
        Clean(&'static [&'static str]),
        Unjudged(&'static str),
        Dead {
            id: &'static str,
            risk: RiskScore,
            selected: bool,
            asked: Option<&'static [&'static str]>,
            detail: Option<&'static str>,
        },
    }
    struct Case {
        name: &'static str,
        reg: String,
        net: Net,
        probe: Result<(), &'static str>,
        expect: Expect,
    }
    let dead = |id, risk, selected, asked, detail| Expect::Dead {
        id,
        risk,
        selected,
        asked,
        detail,
    };
    let refused = Err("connection refused");
    let timeout = Err("timed out");

    let cases = [
        Case {
            name: "WinHTTP direct",
            reg: real_winhttp_direct(),
            net: Net::Online,
            probe: Ok(()),
            expect: Expect::Clean(&[]),
        },
        Case {
            name: "WinHTTP answering",
            reg: winhttp_with_proxy("proxy.corp:8080", "<local>"),
            net: Net::Online,
            probe: Ok(()),
            expect: Expect::Clean(&["proxy.corp:8080"]),
        },
        Case {
            name: "WinHTTP dead local list",
            reg: winhttp_with_proxy("http=127.0.0.1:8888;https=127.0.0.1:8889", ""),
            net: Net::Online,
            probe: refused,
            expect: dead(
                "net_winhttp_proxy_dead",
                RiskScore::Low,
                true,
                Some(&["127.0.0.1:8888", "127.0.0.1:8889"]),
                Some("127.0.0.1:8889: connection refused"),
            ),
        },
        Case {
            name: "WinHTTP dead remote",
            reg: winhttp_with_proxy("proxy.corp.example:8080", "<local>"),
            net: Net::Online,
            probe: timeout,
            expect: dead(
                "net_winhttp_proxy_dead",
                RiskScore::Medium,
                false,
                None,
                None,
            ),
        },
        Case {
            name: "WinHTTP remote offline",
            reg: winhttp_with_proxy("proxy.corp:8080", ""),
            net: Net::Offline,
            probe: refused,
            expect: Expect::Unjudged("WinHTTP proxy not judged"),
        },
        Case {
            name: "captured settings direct",
            reg: real_internet_settings(),
            net: Net::Online,
            probe: Err("x"),
            expect: Expect::Clean(&[]),
        },
        Case {
            name: "answering user proxy",
            reg: internet_settings_with_proxy("proxy.school:3128"),
            net: Net::Online,
            probe: Ok(()),
            expect: Expect::Clean(&["proxy.school:3128"]),
        },
        Case {
            name: "dead local user proxy",
            reg: internet_settings_with_proxy("127.0.0.1:8888"),
            net: Net::Online,
            probe: refused,
            expect: dead(
                "net_proxy_active",
                RiskScore::Low,
                true,
                Some(&["127.0.0.1:8888"]),
                Some("127.0.0.1:8888: connection refused"),
            ),
        },
        Case {
            name: "dead remote user proxy",
            reg: internet_settings_with_proxy("proxy.corp.example:8080"),
            net: Net::Online,
            probe: timeout,
            expect: dead("net_proxy_active", RiskScore::Medium, false, None, None),
        },
        Case {
            name: "dead mixed user proxy",
            reg: internet_settings_with_proxy("http=127.0.0.1:8888;https=proxy.corp.example:8443"),
            net: Net::Online,
            probe: refused,
            expect: dead("net_proxy_active", RiskScore::Medium, false, None, None),
        },
        Case {
            name: "remote user proxy offline",
            reg: internet_settings_with_proxy("proxy.school:3128"),
            net: Net::Offline,
            probe: refused,
            expect: Expect::Unjudged("Proxy not judged"),
        },
        Case {
            name: "local user proxy offline",
            reg: internet_settings_with_proxy("127.0.0.1:8888"),
            net: Net::Offline,
            probe: refused,
            expect: dead(
                "net_proxy_active",
                RiskScore::Low,
                true,
                Some(&["127.0.0.1:8888"]),
                None,
            ),
        },
        Case {
            name: "answering remote PAC",
            reg: internet_settings_with_pac("https://pac.corp.example/proxy.pac"),
            net: Net::Online,
            probe: Ok(()),
            expect: Expect::Clean(&["pac.corp.example:443"]),
        },
        Case {
            name: "answering local PAC",
            reg: internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
            net: Net::Online,
            probe: Ok(()),
            expect: Expect::Clean(&["127.0.0.1:8888"]),
        },
        Case {
            name: "dead local PAC",
            reg: internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
            net: Net::Online,
            probe: refused,
            expect: dead(
                "net_autoconfig_url",
                RiskScore::Low,
                true,
                Some(&["127.0.0.1:8888"]),
                Some("127.0.0.1:8888: connection refused"),
            ),
        },
        Case {
            name: "dead localhost PAC",
            reg: internet_settings_with_pac("http://localhost:8888/proxy.pac"),
            net: Net::Online,
            probe: refused,
            expect: dead(
                "net_autoconfig_url",
                RiskScore::Low,
                true,
                Some(&["localhost:8888"]),
                None,
            ),
        },
        Case {
            name: "dead remote PAC",
            reg: internet_settings_with_pac("https://pac.corp.example/proxy.pac"),
            net: Net::Online,
            probe: timeout,
            expect: dead("net_autoconfig_url", RiskScore::Medium, false, None, None),
        },
        Case {
            name: "remote PAC offline",
            reg: internet_settings_with_pac("https://pac.corp.example/proxy.pac"),
            net: Net::Offline,
            probe: refused,
            expect: Expect::Unjudged("PAC proxy not judged"),
        },
        Case {
            name: "local PAC offline",
            reg: internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
            net: Net::Offline,
            probe: refused,
            expect: dead(
                "net_autoconfig_url",
                RiskScore::Low,
                true,
                Some(&["127.0.0.1:8888"]),
                None,
            ),
        },
        Case {
            name: "file:// PAC ignored",
            reg: internet_settings_with_pac("file:///C:/proxy.pac"),
            net: Net::Online,
            probe: Err("should not probe"),
            expect: Expect::Clean(&[]),
        },
    ];

    let all_ids = [
        "net_winhttp_proxy_dead",
        "net_proxy_active",
        "net_autoconfig_url",
    ];
    for case in cases {
        let probe_res = case.probe.map_err(str::to_string);
        let out = ScanHarness {
            reg_default: Some(CmdOutput::ok(case.reg)),
            proxy_probe: Some(Arc::new(move |_: &str| probe_res.clone())),
            ..ScanHarness::with_net(case.net)
        }
        .run()
        .await;

        if matches!(case.net, Net::Offline) {
            assert!(out.issues.iter().any(|i| i.id == "net_offline_warning"));
        }
        match case.expect {
            Expect::Clean(asked) => {
                assert_eq!(out.probed_endpoints, asked, "{}", case.name);
                assert!(!out.issues.iter().any(|i| all_ids.contains(&i.id.as_str())));
            }
            Expect::Unjudged(step) => {
                assert!(out.probed_endpoints.is_empty(), "{}", case.name);
                assert!(out.has_step(step), "{}", case.name);
                assert!(!out.issues.iter().any(|i| all_ids.contains(&i.id.as_str())));
            }
            Expect::Dead {
                id,
                risk,
                selected,
                asked,
                detail,
            } => {
                if let Some(asked) = asked {
                    assert_eq!(out.probed_endpoints, asked, "{}", case.name);
                }
                let issue = find_issue(&out.issues, id);
                let benefit = if id == "net_winhttp_proxy_dead" {
                    RepairBenefit::Updates
                } else {
                    RepairBenefit::Internet
                };
                assert_eq!(issue.severity, Severity::Warning, "{}", case.name);
                assert_eq!(issue.risk_score, risk, "{}", case.name);
                assert_eq!(issue.is_selected, selected, "{}", case.name);
                assert!(!issue.requires_reboot, "{}", case.name);
                assert_eq!(issue.benefit, Some(benefit), "{}", case.name);
                if let Some(line) = detail {
                    assert!(has_detail_line(issue, line), "{}", case.name);
                }
                for other in all_ids.iter().filter(|&&other| other != id) {
                    assert!(!out.issues.iter().any(|i| i.id == *other), "{}", case.name);
                }
            }
        }
    }
}

#[tokio::test]
async fn pac_and_manual_proxy_coexist_and_backup_step_follows_setting() {
    let both =
        internet_settings_with_proxy_and_pac("127.0.0.1:8888", "http://127.0.0.1:9999/proxy.pac");

    let partial = ScanHarness {
        reg_default: Some(CmdOutput::ok(both.clone())),
        proxy_probe: Some(Arc::new(|endpoint: &str| {
            if endpoint == "127.0.0.1:8888" {
                Ok(())
            } else {
                Err("connection refused".to_string())
            }
        })),
        ..ScanHarness::healthy()
    }
    .run()
    .await;
    assert!(!partial.issues.iter().any(|i| i.id == "net_proxy_active"));
    assert!(partial.issues.iter().any(|i| i.id == "net_autoconfig_url"));

    let all_dead = ScanHarness {
        reg_default: Some(CmdOutput::ok(both)),
        ..ScanHarness::healthy()
    }
    .run()
    .await;
    assert!(all_dead.issues.iter().any(|i| i.id == "net_proxy_active"));
    assert!(all_dead.issues.iter().any(|i| i.id == "net_autoconfig_url"));
    let inet_query = format!("reg.exe query {INTERNET_SETTINGS_KEY}");
    assert_eq!(
        all_dead
            .executed
            .iter()
            .filter(|c| **c == inet_query)
            .count(),
        1
    );

    for (issue_id, reg_out) in [
        (
            "net_winhttp_proxy_dead",
            winhttp_with_proxy("127.0.0.1:8888", ""),
        ),
        (
            "net_proxy_active",
            internet_settings_with_proxy("127.0.0.1:8888"),
        ),
        (
            "net_autoconfig_url",
            internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
        ),
    ] {
        assert_backup_step_delta(issue_id, |backup| ScanHarness {
            reg_default: Some(CmdOutput::ok(reg_out.clone())),
            auto_backup_registry: backup,
            ..ScanHarness::healthy()
        })
        .await;
    }
}

#[tokio::test]
async fn proxy_and_pac_repair_outcomes() {
    #[derive(Clone, Copy)]
    enum Outcome {
        OkBackedUp,
        BackupAborted,
        BackupSkipped,
        ReadbackReverts,
        MutateRefused,
    }
    struct Target {
        name: &'static str,
        issue_id: &'static str,
        backup_key: &'static str,
        trigger: &'static str,
        exact_cmd: String,
        broken: String,
        clean: String,
    }
    let targets = [
        Target {
            name: "winhttp",
            issue_id: "net_winhttp_proxy_dead",
            backup_key: WINHTTP_KEY,
            trigger: "reset proxy",
            exact_cmd: "netsh.exe winhttp reset proxy".to_string(),
            broken: winhttp_with_proxy("proxy.corp:8080", "<local>"),
            clean: real_winhttp_direct(),
        },
        Target {
            name: "user_proxy",
            issue_id: "net_proxy_active",
            backup_key: INTERNET_SETTINGS_KEY,
            trigger: "reg.exe add",
            exact_cmd: format!(
                "reg.exe add {INTERNET_SETTINGS_KEY} /v ProxyEnable /t REG_DWORD /d 0 /f"
            ),
            broken: internet_settings_with_proxy("127.0.0.1:8888"),
            clean: real_internet_settings(),
        },
        Target {
            name: "pac",
            issue_id: "net_autoconfig_url",
            backup_key: INTERNET_SETTINGS_KEY,
            trigger: "reg.exe delete",
            exact_cmd: format!("reg.exe delete {INTERNET_SETTINGS_KEY} /v AutoConfigURL /f"),
            broken: internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
            clean: real_internet_settings(),
        },
    ];

    for target in &targets {
        for (scenario, outcome) in [
            ("ok", Outcome::OkBackedUp),
            ("backup_fail", Outcome::BackupAborted),
            ("no_backup", Outcome::BackupSkipped),
            ("readback_reverts", Outcome::ReadbackReverts),
            ("refused", Outcome::MutateRefused),
        ] {
            let label = format!("{}/{scenario}", target.name);
            let backups = TempDir::new(&format!("net_{}_{scenario}", target.name));
            let export = match outcome {
                Outcome::BackupAborted => CmdOutput::with_output(1, "", "FEHLER"),
                Outcome::BackupSkipped => CmdOutput::with_output(1, "", "must not run"),
                _ => CmdOutput::ok(""),
            };
            let mutate = if matches!(outcome, Outcome::MutateRefused) {
                reg_access_denied()
            } else {
                CmdOutput::ok("")
            };
            let after = if matches!(outcome, Outcome::ReadbackReverts) {
                target.broken.clone()
            } else {
                target.clean.clone()
            };

            let mock = MockCommandRunner::new();
            mock.add_response("reg.exe query", CmdOutput::ok(target.broken.clone()));
            if export.success {
                mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
            }
            mock.add_response("reg.exe export", export);
            mock.add_response(target.trigger, mutate);
            mock.add_response_after(target.trigger, "reg.exe query", CmdOutput::ok(after));

            let res = NetworkModule::with_runner(Arc::new(mock.clone()))
                .with_backup_dir(backups.path().to_path_buf())
                .backing_up_registry(!matches!(outcome, Outcome::BackupSkipped))
                .fix(target.issue_id, None)
                .await;

            let executed = mock.executed();
            let export_pos = export_pos_for(&executed, target.backup_key);
            let mutate_pos = executed.iter().position(|c| c == &target.exact_cmd);
            let readback_ran = mutate_pos.is_some_and(|pos| {
                executed[pos + 1..]
                    .iter()
                    .any(|c| c.starts_with("reg.exe query "))
            });

            match outcome {
                Outcome::OkBackedUp => {
                    assert!(res.is_ok(), "{label}: {res:?}");
                    assert!(
                        export_pos.unwrap() < mutate_pos.unwrap() && readback_ran,
                        "{label}"
                    );
                    assert_eq!(backup_count(&backups), 1, "{label}");
                }
                Outcome::BackupAborted => {
                    assert!(
                        res.is_err() && export_pos.is_some() && mutate_pos.is_none(),
                        "{label}"
                    );
                    assert_eq!(backup_count(&backups), 0, "{label}");
                }
                Outcome::BackupSkipped => {
                    assert!(res.is_ok(), "{label}: {res:?}");
                    assert!(
                        export_pos.is_none() && mutate_pos.is_some() && readback_ran,
                        "{label}"
                    );
                    assert_eq!(backup_count(&backups), 0, "{label}");
                }
                Outcome::ReadbackReverts => {
                    assert!(
                        res.is_err() && export_pos.unwrap() < mutate_pos.unwrap() && readback_ran,
                        "{label}"
                    );
                    assert_eq!(backup_count(&backups), 1, "{label}");
                }
                Outcome::MutateRefused => {
                    assert!(
                        res.is_err() && export_pos.unwrap() < mutate_pos.unwrap() && !readback_ran,
                        "{label}"
                    );
                    assert_eq!(backup_count(&backups), 1, "{label}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. NRPT (VPN Killswitch Leftovers under DnsPolicyConfig)
// ---------------------------------------------------------------------------

#[test]
fn nrpt_rules_parse_and_classify_accurately() {
    let output = nrpt_query_output(&[
        nrpt_subkey_block(
            NRPT_RULE_GUID,
            r".\0",
            0x8,
            Some("0.0.0.0"),
            Some("Killswitch"),
        ),
        nrpt_subkey_block(
            NRPT_CORP_GUID,
            r".corp.local\0",
            0x8,
            Some("10.50.0.10"),
            None,
        ),
        nrpt_subkey_block(NRPT_DA_GUID, r".\0", 0x2, None, Some("DirectAccess")),
        nrpt_subkey_block("EmptyCatchAll", r".\0", 0x8, Some(""), None),
        nrpt_subkey_block("LoopbackCatchAll", r".\0", 0x8, Some("127.0.0.1;::1"), None),
        nrpt_subkey_block(
            "RemoteCatchAll",
            r".\0",
            0x8,
            Some("10.64.0.1;10.64.0.2"),
            None,
        ),
        nrpt_subkey_block("DnssecOnly", r".\0", 0x1, None, None),
        nrpt_subkey_block("DisabledRule", r".\0", 0x0, Some("10.64.0.1"), None),
        nrpt_subkey_block("MalformedCatchAll", r".\0", 0x8, Some("not-an-ip"), None),
        nrpt_subkey_block("Ipv6Blackhole", r".\0", 0x8, Some("::"), None),
    ]);
    let rules = parse_nrpt_rules(&registry::parse_reg_query(&output));
    let by_name = |name: &str| rules.iter().find(|r| r.subkey_name == name).unwrap();

    assert_eq!(
        by_name(NRPT_RULE_GUID).comment.as_deref(),
        Some("Killswitch")
    );
    assert_eq!(
        nrpt_issue_id(by_name(NRPT_RULE_GUID)),
        nrpt_issue_id_for(NRPT_RULE_GUID)
    );

    for (name, kind) in [
        (NRPT_RULE_GUID, Some(NrptServersKind::Blackhole)),
        (NRPT_CORP_GUID, None),
        (NRPT_DA_GUID, None),
        ("EmptyCatchAll", Some(NrptServersKind::Blackhole)),
        (
            "LoopbackCatchAll",
            Some(NrptServersKind::Loopback(vec![
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ])),
        ),
        (
            "RemoteCatchAll",
            Some(NrptServersKind::Remote(vec![
                "10.64.0.1".to_string(),
                "10.64.0.2".to_string(),
            ])),
        ),
        ("DnssecOnly", None),
        ("DisabledRule", None),
        ("MalformedCatchAll", Some(NrptServersKind::Blackhole)),
        ("Ipv6Blackhole", Some(NrptServersKind::Blackhole)),
    ] {
        assert_eq!(by_name(name).catch_all_generic_dns(), kind, "{name}");
    }
}

#[tokio::test]
async fn nrpt_scan_matrix() {
    let rule = |servers: Option<&str>| {
        CmdOutput::ok(nrpt_query_output(&[nrpt_subkey_block(
            NRPT_RULE_GUID,
            r".\0",
            0x8,
            servers,
            Some("VPN"),
        )]))
    };
    let legit_rules = CmdOutput::ok(nrpt_query_output(&[
        nrpt_subkey_block(
            NRPT_CORP_GUID,
            r".corp.local\0",
            0x8,
            Some("10.50.0.10"),
            None,
        ),
        nrpt_subkey_block(NRPT_DA_GUID, r".\0", 0xa, Some(""), Some("DirectAccess")),
        nrpt_subkey_block("DnssecRule", r".\0", 0x1, None, None),
    ]));

    enum Expect {
        Ignored { no_probe: bool, not_checked: bool },
        Critical(Option<String>, Option<&'static str>),
        Warning,
    }
    struct Case {
        name: &'static str,
        nrpt: CmdOutput,
        net: Net,
        probe: Option<CmdOutput>,
        expect: Expect,
    }

    let rule_path = format!(r"{NRPT_KEY}\{NRPT_RULE_GUID}");
    let ignored = |no_probe, not_checked| Expect::Ignored {
        no_probe,
        not_checked,
    };
    let cases = [
        Case {
            name: "blackhole empty online",
            nrpt: rule(Some("")),
            net: Net::DnsDown,
            probe: None,
            expect: Expect::Critical(Some(rule_path.clone()), None),
        },
        Case {
            name: "blackhole 0.0.0.0 online",
            nrpt: rule(Some("0.0.0.0")),
            net: Net::DnsDown,
            probe: None,
            expect: Expect::Critical(Some(rule_path.clone()), None),
        },
        Case {
            name: "blackhole missing value online",
            nrpt: rule(None),
            net: Net::DnsDown,
            probe: None,
            expect: Expect::Critical(Some(rule_path), None),
        },
        Case {
            name: "blackhole offline",
            nrpt: rule(Some("0.0.0.0")),
            net: Net::Offline,
            probe: None,
            expect: Expect::Warning,
        },
        Case {
            name: "blackhole dormant",
            nrpt: rule(Some("0.0.0.0")),
            net: Net::Online,
            probe: None,
            expect: Expect::Warning,
        },
        Case {
            name: "working loopback not probed",
            nrpt: rule(Some("127.0.0.1")),
            net: Net::Online,
            probe: Some(server_timeout()),
            expect: ignored(true, false),
        },
        Case {
            name: "dead loopback timeout online",
            nrpt: rule(Some("127.0.0.1")),
            net: Net::DnsDown,
            probe: Some(server_timeout()),
            expect: Expect::Critical(None, None),
        },
        Case {
            name: "dead loopback timeout offline",
            nrpt: rule(Some("127.0.0.1")),
            net: Net::Offline,
            probe: Some(server_timeout()),
            expect: Expect::Warning,
        },
        Case {
            name: "dead loopback 10054 online",
            nrpt: rule(Some("127.0.0.53")),
            net: Net::DnsDown,
            probe: Some(server_conn_reset()),
            expect: Expect::Critical(None, Some("127.0.0.53: 10054:")),
        },
        Case {
            name: "dead loopback 10054 offline",
            nrpt: rule(Some("127.0.0.53")),
            net: Net::Offline,
            probe: Some(server_conn_reset()),
            expect: Expect::Warning,
        },
        Case {
            name: "active remote VPN",
            nrpt: rule(Some("10.64.0.1")),
            net: Net::Online,
            probe: Some(server_timeout()),
            expect: ignored(true, false),
        },
        Case {
            name: "remote VPN offline",
            nrpt: rule(Some("10.64.0.1")),
            net: Net::Offline,
            probe: Some(server_timeout()),
            expect: ignored(true, false),
        },
        Case {
            name: "remote VPN answers",
            nrpt: rule(Some("10.64.0.1")),
            net: Net::DnsDown,
            probe: Some(server_answers()),
            expect: ignored(false, false),
        },
        Case {
            name: "orphaned remote VPN online",
            nrpt: rule(Some("10.64.0.1")),
            net: Net::DnsDown,
            probe: Some(server_timeout()),
            expect: Expect::Critical(Some("GenericDNSServers: 10.64.0.1".to_string()), None),
        },
        Case {
            name: "corporate/DirectAccess/DNSSEC",
            nrpt: legit_rules,
            net: Net::DnsDown,
            probe: Some(server_timeout()),
            expect: ignored(true, false),
        },
        Case {
            name: "missing key is healthy",
            nrpt: reg_not_found(),
            net: Net::Online,
            probe: None,
            expect: ignored(true, false),
        },
        Case {
            name: "access denied is not_checked",
            nrpt: reg_access_denied(),
            net: Net::Online,
            probe: None,
            expect: ignored(true, true),
        },
    ];

    for case in cases {
        let out = ScanHarness {
            nrpt: Some(case.nrpt),
            tcpip: Some(CmdOutput::ok(real_tcpip_interfaces())),
            server_probe: case.probe,
            ..ScanHarness::with_net(case.net)
        }
        .run()
        .await;

        let unchecked = out.not_checked.iter().any(|n| n == NRPT_NOT_CHECKED);
        match case.expect {
            Expect::Ignored {
                no_probe,
                not_checked,
            } => {
                assert!(
                    !out.issues
                        .iter()
                        .any(|i| i.id.starts_with("net_nrpt_dead_")),
                    "{}",
                    case.name
                );
                assert_eq!(unchecked, not_checked, "{}", case.name);
                if no_probe {
                    assert!(
                        !out.executed.iter().any(|c| c.contains(SERVER_PROBE)),
                        "{}",
                        case.name
                    );
                }
            }
            Expect::Critical(detail_line, detail_prefix) => {
                let issue = find_issue(&out.issues, &nrpt_issue_id_for(NRPT_RULE_GUID));
                assert!(
                    !unchecked && issue.is_selected && !issue.requires_reboot,
                    "{}",
                    case.name
                );
                assert_eq!(issue.severity, Severity::Critical, "{}", case.name);
                assert_eq!(issue.risk_score, RiskScore::Medium, "{}", case.name);
                assert_eq!(
                    issue.benefit,
                    Some(RepairBenefit::Internet),
                    "{}",
                    case.name
                );
                assert!(!out.issues.iter().any(|i| i.id == "net_dns_failure"));
                if let Some(line) = detail_line {
                    assert!(has_detail_line(issue, &line), "{}", case.name);
                }
                if let Some(prefix) = detail_prefix {
                    assert!(has_detail_prefix(issue, prefix), "{}", case.name);
                }
            }
            Expect::Warning => {
                let issue = find_issue(&out.issues, &nrpt_issue_id_for(NRPT_RULE_GUID));
                assert!(!unchecked && !issue.is_selected, "{}", case.name);
                assert_eq!(issue.severity, Severity::Warning, "{}", case.name);
                assert_eq!(issue.risk_score, RiskScore::Medium, "{}", case.name);
            }
        }
    }
}

fn nrpt_repair_mock(
    before: String,
    export: CmdOutput,
    delete: CmdOutput,
    after: String,
    resolver: CmdOutput,
) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(before));
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("reg.exe delete", delete);
    mock.add_response("ipconfig.exe", CmdOutput::ok(""));
    mock.add_response(PROBE, resolver);
    mock.add_response_after("reg.exe delete", "reg.exe query", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn nrpt_repair_outcomes() {
    #[derive(Clone, Copy)]
    enum Outcome {
        OkBackedUp,
        BackupAborted,
        BackupSkipped,
        ReadbackStays,
        DeleteRefused,
        RemoteResolvesNoOp,
    }
    let killswitch = nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        Some("Killswitch"),
    );
    let corp = nrpt_subkey_block(
        NRPT_CORP_GUID,
        r".corp.local\0",
        0x8,
        Some("10.50.0.10"),
        None,
    );
    let remote = nrpt_subkey_block(NRPT_RULE_GUID, r".\0", 0x8, Some("10.64.0.1"), None);
    let exact_key = format!(r"{NRPT_KEY}\{NRPT_RULE_GUID}");
    let exact_delete = format!("reg.exe delete {exact_key} /f");

    for (name, outcome) in [
        ("ok", Outcome::OkBackedUp),
        ("backup_fail", Outcome::BackupAborted),
        ("no_backup", Outcome::BackupSkipped),
        ("readback_stays", Outcome::ReadbackStays),
        ("refused", Outcome::DeleteRefused),
        ("remote_resolves", Outcome::RemoteResolvesNoOp),
    ] {
        let backups = TempDir::new(&format!("net_nrpt_{name}"));
        let before = match outcome {
            Outcome::OkBackedUp => nrpt_query_output(&[killswitch.clone(), corp.clone()]),
            Outcome::RemoteResolvesNoOp => nrpt_query_output(std::slice::from_ref(&remote)),
            _ => nrpt_query_output(std::slice::from_ref(&killswitch)),
        };
        let after = match outcome {
            Outcome::OkBackedUp => nrpt_query_output(std::slice::from_ref(&corp)),
            Outcome::ReadbackStays => nrpt_query_output(std::slice::from_ref(&killswitch)),
            _ => nrpt_query_output(&[]),
        };
        let export = match outcome {
            Outcome::BackupAborted => CmdOutput::with_output(1, "", "FEHLER"),
            Outcome::BackupSkipped => CmdOutput::with_output(1, "", "must not run"),
            _ => CmdOutput::ok(""),
        };
        let delete = if matches!(outcome, Outcome::DeleteRefused) {
            reg_access_denied()
        } else {
            CmdOutput::ok("")
        };
        let resolver = if matches!(outcome, Outcome::RemoteResolvesNoOp) {
            resolved()
        } else {
            not_resolved()
        };

        let mock = nrpt_repair_mock(before, export, delete, after, resolver);
        let res = NetworkModule::with_runner(Arc::new(mock.clone()))
            .with_backup_dir(backups.path().to_path_buf())
            .backing_up_registry(!matches!(outcome, Outcome::BackupSkipped))
            .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
            .await;

        let executed = mock.executed();
        let export_pos = export_pos_for(&executed, &exact_key);
        let delete_pos = executed.iter().position(|c| c == &exact_delete);
        let flush_pos = executed.iter().position(|c| c == "ipconfig.exe /flushdns");
        match outcome {
            Outcome::OkBackedUp => {
                assert!(res.is_ok(), "{res:?}");
                assert!(
                    export_pos.unwrap() < delete_pos.unwrap()
                        && delete_pos.unwrap() < flush_pos.unwrap()
                );
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::BackupAborted => {
                assert!(
                    res.is_err()
                        && export_pos.is_some()
                        && delete_pos.is_none()
                        && flush_pos.is_none()
                );
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::BackupSkipped => {
                assert!(res.is_ok(), "{res:?}");
                assert!(export_pos.is_none() && delete_pos.unwrap() < flush_pos.unwrap());
                assert_eq!(backup_count(&backups), 0);
            }
            Outcome::ReadbackStays => {
                assert!(
                    res.is_err()
                        && export_pos.unwrap() < delete_pos.unwrap()
                        && flush_pos.is_none()
                );
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::DeleteRefused => {
                assert!(
                    res.is_err()
                        && export_pos.unwrap() < delete_pos.unwrap()
                        && flush_pos.is_none()
                );
                assert_eq!(backup_count(&backups), 1);
            }
            Outcome::RemoteResolvesNoOp => {
                assert!(res.is_ok(), "{res:?}");
                assert!(export_pos.is_none() && delete_pos.is_none() && flush_pos.is_none());
                assert_eq!(backup_count(&backups), 0);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. NCSI Active Probing (`EnableActiveProbing`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ncsi_scan_outcomes() {
    let expected_prefix = format!(r"{NCSI_INTERNET_KEY}\{NCSI_ACTIVE_PROBING_VALUE} = 0");
    for (name, ncsi, expect_finding, expect_not_checked) in [
        (
            "zero raises finding",
            CmdOutput::ok(ncsi_reg_output(0)),
            true,
            false,
        ),
        (
            "one is healthy",
            CmdOutput::ok(ncsi_reg_output(1)),
            false,
            false,
        ),
        ("missing defaults healthy", reg_not_found(), false, false),
        (
            "access denied is not_checked",
            reg_access_denied(),
            false,
            true,
        ),
    ] {
        let out = ScanHarness {
            ncsi: Some(ncsi),
            ..ScanHarness::healthy()
        }
        .run()
        .await;
        let found = out
            .issues
            .iter()
            .find(|i| i.id == "net_ncsi_probing_disabled");
        assert_eq!(found.is_some(), expect_finding, "{name}");
        if expect_not_checked {
            assert_eq!(out.not_checked, [NCSI_NOT_CHECKED], "{name}");
        } else {
            assert!(out.not_checked.is_empty(), "{name}: {:?}", out.not_checked);
        }
        if let Some(issue) = found {
            assert_eq!(issue.severity, Severity::Warning);
            assert_eq!(issue.risk_score, RiskScore::Low);
            assert!(issue.is_selected && !issue.requires_reboot);
            assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
            assert!(has_detail_prefix(issue, &expected_prefix));
        }
    }

    assert_backup_step_delta("net_ncsi_probing_disabled", |backup| ScanHarness {
        ncsi: Some(CmdOutput::ok(ncsi_reg_output(0))),
        auto_backup_registry: backup,
        ..ScanHarness::healthy()
    })
    .await;
}

fn ncsi_repair_mock(before: CmdOutput, add: CmdOutput, after: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", before);
    mock.add_response("reg.exe add", add);
    mock.add_response_after("reg.exe add", "reg.exe query", after);
    mock
}

#[tokio::test]
async fn ncsi_repair_outcomes() {
    #[derive(Clone, Copy)]
    enum Outcome {
        OkBackedUp,
        BackupDirBlocked,
        BackupSkipped,
        ReadbackReverts,
        AddRefused,
        AlreadyEnabledNoOp,
    }
    let exact_add = format!(
        "reg.exe add {NCSI_INTERNET_KEY} /v {NCSI_ACTIVE_PROBING_VALUE} /t REG_DWORD /d 1 /f"
    );

    for (name, outcome) in [
        ("ok", Outcome::OkBackedUp),
        ("backup_fail", Outcome::BackupDirBlocked),
        ("no_backup", Outcome::BackupSkipped),
        ("readback_reverts", Outcome::ReadbackReverts),
        ("refused", Outcome::AddRefused),
        ("noop", Outcome::AlreadyEnabledNoOp),
    ] {
        let dir = TempDir::new(&format!("net_ncsi_{name}"));
        let blocked = matches!(outcome, Outcome::BackupDirBlocked);
        let backup_path = if blocked {
            let file = dir.path().join("not_a_dir");
            std::fs::write(&file, b"x").unwrap();
            file
        } else {
            dir.path().to_path_buf()
        };
        let before = if matches!(outcome, Outcome::AlreadyEnabledNoOp) {
            reg_not_found()
        } else {
            CmdOutput::ok(ncsi_reg_output(0))
        };
        let add = if matches!(outcome, Outcome::AddRefused) {
            reg_access_denied()
        } else {
            CmdOutput::ok("")
        };
        let after = if matches!(outcome, Outcome::ReadbackReverts) {
            CmdOutput::ok(ncsi_reg_output(0))
        } else {
            CmdOutput::ok(ncsi_reg_output(1))
        };

        let mock = ncsi_repair_mock(before, add, after);
        let res = NetworkModule::with_runner(Arc::new(mock.clone()))
            .with_backup_dir(backup_path.clone())
            .backing_up_registry(!matches!(outcome, Outcome::BackupSkipped))
            .fix("net_ncsi_probing_disabled", None)
            .await;

        let executed = mock.executed();
        let add_pos = executed.iter().position(|c| c == &exact_add);
        let readback_ran = add_pos.is_some_and(|pos| {
            executed[pos + 1..]
                .iter()
                .any(|c| c.starts_with("reg.exe query "))
        });
        match outcome {
            Outcome::OkBackedUp => {
                assert!(res.is_ok() && add_pos.is_some() && readback_ran);
                let records = RegBackupManager::with_dir(backup_path).list_backups();
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].key_path, NCSI_INTERNET_KEY);
            }
            Outcome::BackupDirBlocked => assert!(res.is_err() && add_pos.is_none()),
            Outcome::BackupSkipped => {
                assert!(res.is_ok() && add_pos.is_some() && readback_ran);
                assert!(
                    RegBackupManager::with_dir(backup_path)
                        .list_backups()
                        .is_empty()
                );
            }
            Outcome::ReadbackReverts => {
                assert!(res.is_err() && add_pos.is_some() && readback_ran);
                assert_eq!(
                    RegBackupManager::with_dir(backup_path).list_backups().len(),
                    1
                );
            }
            Outcome::AddRefused => {
                assert!(res.is_err() && add_pos.is_some() && !readback_ran);
                assert_eq!(
                    RegBackupManager::with_dir(backup_path).list_backups().len(),
                    1
                );
            }
            Outcome::AlreadyEnabledNoOp => {
                assert!(res.is_ok() && add_pos.is_none());
                assert!(
                    RegBackupManager::with_dir(backup_path)
                        .list_backups()
                        .is_empty()
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 8. `not_checked` Reporting & Progress Log Invariants (#338)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn not_checked_notes_cover_all_failures_and_clear_on_clean_scan() {
    let all_refused = ScanHarness {
        catalog: Some(reg_access_denied()),
        adapters: Some(reg_access_denied()),
        resolver: Some(CmdOutput::failed(1, "")),
        reg_default: Some(reg_access_denied()),
        healthy_extras: false,
        prior_not_checked: Some("From the scan before."),
        ..ScanHarness::healthy()
    }
    .run()
    .await;
    assert_eq!(
        all_refused.not_checked,
        [
            ADAPTERS_NOT_CHECKED,
            NRPT_NOT_CHECKED,
            RESOLVER_NOT_CHECKED,
            PROXY_NOT_CHECKED,
            WINHTTP_NOT_CHECKED,
            NCSI_NOT_CHECKED,
            WINSOCK_NOT_CHECKED,
            tcp_tuning::NOT_CHECKED,
            routes::NOT_CHECKED,
            capi2::NOT_CHECKED,
        ]
    );

    let dns_refused = ScanHarness {
        tcpip: Some(reg_access_denied()),
        prior_not_checked: Some("From the scan before."),
        ..ScanHarness::with_net(Net::DnsDown)
    }
    .run()
    .await;
    assert_eq!(dns_refused.not_checked, [DNS_SERVERS_NOT_CHECKED]);

    let timed_out_scan = ScanHarness {
        catalog: None,
        catalog_timeout: true,
        prior_not_checked: Some("From the scan before."),
        ..ScanHarness::healthy()
    }
    .run()
    .await;
    assert_eq!(timed_out_scan.not_checked, [WINSOCK_NOT_CHECKED]);
    let reasons: Vec<&str> = timed_out_scan
        .progress
        .iter()
        .filter(|p| p.current_step == "Winsock catalog not checked")
        .filter_map(|p| p.log_message.as_deref())
        .collect();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    let expected_timeout = timed_out("reg.exe", Duration::from_secs(10));
    assert!(
        reasons[0].ends_with(&expected_timeout),
        "expected timeout suffix '{expected_timeout}', got {:?}",
        reasons[0]
    );

    let clean = ScanHarness {
        prior_not_checked: Some("From the scan before."),
        ..ScanHarness::healthy()
    }
    .run()
    .await;
    assert!(clean.not_checked.is_empty(), "{:?}", clean.not_checked);

    let offline_proxy = ScanHarness {
        reg_default: Some(CmdOutput::ok(internet_settings_with_proxy(
            "proxy.school:3128",
        ))),
        prior_not_checked: Some("From the scan before."),
        ..ScanHarness::with_net(Net::Offline)
    }
    .run()
    .await;
    assert!(
        offline_proxy.not_checked.is_empty(),
        "{:?}",
        offline_proxy.not_checked
    );
}
