use super::adapters::{
    ADAPTERS_SCRIPT, adapter_off_issue_id, dead_dns_issue_id, enable_adapter_script, guid_slug,
    no_dhcp_issue_id,
};
use super::dns::{dns_probe_failure, dns_probe_script, reset_dns_script, server_probe_script};
use super::proxy::{WINHTTP_KEY, real_proxy_probe};
use super::winsock::provider_is_missing_where;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::test_tmp::TempDir;

/// What the resolver probe prints for `dns.google`, as captured.
fn resolved() -> CmdOutput {
    CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_resolve_dns_google.bin"
    )))
}

/// The probe for a name that does not exist, on a German Windows: exit 1.
fn not_resolved() -> CmdOutput {
    CmdOutput::with_output(
        1,
        crate::utils::decode::decode_output(include_bytes!(
            "../../../tests/fixtures/console/powershell_resolve_dns_nxdomain_de.bin"
        )),
        "",
    )
}

/// What the mock matches the resolver probe by.
const PROBE: &str = "Resolve-DnsName";

#[test]
fn only_an_address_counts_as_resolved() {
    assert!(dns_probe_resolved(&resolved()));
    assert!(!dns_probe_resolved(&not_resolved()));
    assert!(!dns_probe_resolved(&CmdOutput::ok("")));
    assert!(!dns_probe_resolved(&CmdOutput::with_output(
        1, "8.8.8.8", ""
    )));
}

#[test]
fn a_failed_probe_is_named_by_its_error_id() {
    let why = dns_probe_failure(&not_resolved());
    assert!(why.starts_with("DNS_ERROR_RCODE_NAME_ERROR: "), "{why}");
    assert_eq!(
        dns_probe_failure(&CmdOutput::failed(1, "boom\r\nmore")),
        "no address returned (exit code Some(1)) boom"
    );
}

/// `reg query` of [`WINSOCK_CATALOG`] with its subkeys on CI's runner, as
/// captured.
fn real_catalog() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_winsock_catalog.bin"
    ))
}

/// What a test's mock answers `reg query` of the catalog with. Given
/// first, before any answer for `reg.exe` in general, which would
/// otherwise answer it.
const CATALOG: &str = "Protocol_Catalog9";

/// [`real_catalog`] with the hex of the `PackedCatalogItem` of `entry`
/// (`Catalog_Entries64\000000000001`) passed through `edit`.
fn catalog_with_item(entry: &str, edit: impl Fn(&str) -> String) -> String {
    const ITEM: &str = "    PackedCatalogItem    REG_BINARY    ";
    let mut in_entry = false;
    let lines: Vec<String> = real_catalog()
        .lines()
        .map(|line| {
            if line.starts_with("HKEY_") {
                in_entry = line.ends_with(&format!("\\{entry}"));
            }
            match line.strip_prefix(ITEM) {
                Some(hex) if in_entry => format!("{ITEM}{}", edit(hex)),
                _ => line.to_string(),
            }
        })
        .collect();
    lines.join("\r\n")
}

/// [`real_catalog`] with `entry` naming the provider `path`.
fn catalog_naming(entry: &str, path: &str) -> String {
    catalog_with_item(entry, |hex| {
        let mut field = path.as_bytes().to_vec();
        field.resize(260, 0);
        let field: String = field.iter().map(|b| format!("{b:02X}")).collect();
        format!("{field}{}", &hex[field.len()..])
    })
}

fn providers_of(catalog: &str) -> Option<Vec<WinsockProvider>> {
    winsock_catalog_providers(&registry::parse_reg_query(catalog))
}

#[test]
fn provider_paths_are_read_from_the_registry() {
    let providers = providers_of(&real_catalog()).unwrap();
    assert_eq!(providers.len(), 28, "{providers:?}");
    assert!(
        providers
            .iter()
            .all(|p| p.path == r"%SystemRoot%\system32\mswsock.dll")
    );
    // Each of the 14 providers is in both catalogs, the one for 64-bit
    // programs listed first.
    assert_eq!(providers.iter().filter(|p| p.for_32_bit).count(), 14);
    assert!(!providers[0].for_32_bit && providers[27].for_32_bit);
}

#[test]
fn the_catalog_an_entry_is_in_says_who_loads_it() {
    let catalog = catalog_naming(r"Catalog_Entries64\000000000013", r"C:\VPN\lsp64.dll");
    let providers = providers_of(&catalog).unwrap();
    assert!(providers.contains(&provider(r"C:\VPN\lsp64.dll", false)));

    let catalog = catalog_naming(r"Catalog_Entries\000000000013", r"C:\VPN\lsp32.dll");
    let providers = providers_of(&catalog).unwrap();
    assert!(providers.contains(&provider(r"C:\VPN\lsp32.dll", true)));
    assert_eq!(providers.len(), 28);
}

/// An entry whose path cannot be read, or an answer without the catalog
/// in it, is a catalog not read: no evidence of damage.
#[test]
fn what_holds_no_readable_path_is_not_a_catalog() {
    let truncated = catalog_with_item(r"Catalog_Entries64\000000000001", |hex| {
        hex[..14].to_string()
    });
    assert_eq!(providers_of(&truncated), None);
    let no_path = catalog_with_item(r"Catalog_Entries\000000000002", |hex| {
        format!("00{}", &hex[2..])
    });
    assert_eq!(providers_of(&no_path), None);
    assert_eq!(providers_of(&real_internet_settings()), None);
    assert_eq!(providers_of(""), None);
}

/// The catalog's own key and the two keys of entries, with no entry
/// under them.
fn catalog_without_entries() -> String {
    let catalog = real_catalog();
    let mut keep = false;
    let lines: Vec<&str> = catalog
        .lines()
        .filter(|line| {
            if line.starts_with("HKEY_") {
                keep =
                    !line.contains(r"\Catalog_Entries\") && !line.contains(r"\Catalog_Entries64\");
            }
            keep
        })
        .collect();
    lines.join("\r\n")
}

fn provider(path: &str, for_32_bit: bool) -> WinsockProvider {
    WinsockProvider {
        path: path.to_string(),
        for_32_bit,
    }
}

#[test]
fn a_provider_that_exists_is_not_missing() {
    for for_32_bit in [false, true] {
        assert!(!provider_is_missing(&provider(
            r"%SystemRoot%\system32\mswsock.dll",
            for_32_bit
        )));
        assert!(provider_is_missing(&provider(
            r"%SystemRoot%\system32\winmedic-uninstalled-lsp.dll",
            for_32_bit
        )));
        // Cannot be expanded here, so it cannot be judged.
        assert!(!provider_is_missing(&provider(
            r"%WINMEDIC_NO_SUCH_VAR%\lsp.dll",
            for_32_bit
        )));
    }
}

/// A component that ships a 32-bit DLL only puts it where 32-bit
/// programs find it. Looked for in the 64-bit folder, it was "gone".
#[test]
fn a_32_bit_provider_is_looked_for_where_32_bit_programs_load_it() {
    let only_in_syswow64 = |path: &std::path::Path| {
        path.to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\syswow64\vendor32.dll")
    };
    let entry = |for_32_bit| provider(r"%SystemRoot%\System32\vendor32.dll", for_32_bit);
    assert!(!provider_is_missing_where(&entry(true), &only_in_syswow64));
    // The same path in the 64-bit catalog does name a file that is gone.
    assert!(provider_is_missing_where(&entry(false), &only_in_syswow64));

    // Outside the Windows folder nothing is redirected.
    let elsewhere = provider(r"C:\Program Files (x86)\Vendor\lsp32.dll", true);
    assert!(provider_is_missing_where(&elsewhere, &|_| false));
    assert!(!provider_is_missing_where(&elsewhere, &|_| true));
}

async fn scan_winsock(catalog: CmdOutput) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, catalog);
    mock.add_response(PROBE, resolved());
    let module = NetworkModule::with_runner(Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    (issues, module.not_checked())
}

#[tokio::test]
async fn a_healthy_catalog_is_not_a_finding() {
    let (issues, notes) = scan_winsock(CmdOutput::ok(real_catalog())).await;
    assert!(!issues.iter().any(|i| i.id == "net_winsock_corrupt"));
    assert!(!notes.iter().any(|n| n == WINSOCK_NOT_CHECKED));
}

#[tokio::test]
async fn a_catalog_entry_without_its_dll_is_a_finding() {
    let catalog = catalog_naming(
        r"Catalog_Entries64\000000000001",
        r"C:\Program Files\GoneVPN\gone_lsp.dll",
    );
    let (issues, _) = scan_winsock(CmdOutput::ok(catalog)).await;
    let issue = issues
        .iter()
        .find(|i| i.id == "net_winsock_corrupt")
        .expect("a dangling LSP is corruption");
    assert!(issue.technical_details.contains("gone_lsp.dll"));
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
}

#[tokio::test]
async fn an_unparseable_catalog_is_not_checked_not_corrupt() {
    let truncated = catalog_with_item(r"Catalog_Entries64\000000000001", |hex| {
        hex[..14].to_string()
    });
    for bad in [String::new(), truncated] {
        let (issues, notes) = scan_winsock(CmdOutput::ok(bad)).await;
        assert!(
            !issues.iter().any(|i| i.id == "net_winsock_corrupt"),
            "unparseable catalog output must not recommend a high-risk Winsock reset: {issues:?}"
        );
        assert!(notes.iter().any(|n| n == WINSOCK_NOT_CHECKED), "{notes:?}");
    }
}

#[tokio::test]
async fn an_empty_catalog_is_a_finding() {
    assert_eq!(providers_of(&catalog_without_entries()), Some(Vec::new()));
    let (issues, _) = scan_winsock(CmdOutput::ok(catalog_without_entries())).await;
    assert!(issues.iter().any(|i| i.id == "net_winsock_corrupt"));
}

#[tokio::test]
async fn the_resolver_check_never_pins_a_public_dns_server() {
    // A machine whose own resolver works, on a network that blocks outbound
    // queries to 8.8.8.8. Pinning that server reported a critical DNS
    // failure here that no repair could ever clear.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PROBE, resolved());

    let module = NetworkModule::with_runner(Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();

    assert!(
        !issues.iter().any(|i| i.id == "net_dns_failure"),
        "a working resolver must not be reported"
    );
    let lookup = mock
        .executed()
        .into_iter()
        .find(|c| c.contains(PROBE))
        .expect("the scan must ask the resolver");
    assert!(lookup.contains("-Name 'dns.google'"), "{lookup}");
    assert!(
        !lookup.contains("-Server"),
        "no server argument - the query has to go through the configured resolver"
    );
}

#[tokio::test]
async fn a_repair_that_did_not_restore_resolution_reports_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ipconfig.exe", CmdOutput::ok(""));

    let module = NetworkModule::with_runner(Arc::new(mock));
    let err = module.fix("net_dns_failure", None).await.unwrap_err();

    assert!(err.contains("still do not resolve"));
    assert!(
        err.contains("dns.google"),
        "the message has to say what was tried"
    );
    assert!(err.contains("DHCP leases refreshed"));
    assert!(!err.contains("re-registered"));
}

#[tokio::test]
async fn a_repair_that_restored_resolution_reports_success() {
    let mock = MockCommandRunner::new();
    mock.add_response(PROBE, resolved());
    mock.add_response("ipconfig.exe", CmdOutput::ok(""));

    let module = NetworkModule::with_runner(Arc::new(mock));
    let msg = module.fix("net_dns_failure", None).await.unwrap();

    assert!(msg.contains("working again"));
    assert!(msg.contains("DHCP leases refreshed"));
    assert!(!msg.contains("re-registered"));
}

#[tokio::test]
async fn test_network_detects_dns_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PROBE, not_resolved());
    // ping succeeds (IP reachable)
    mock.add_response(
        "ping.exe",
        CmdOutput::ok("Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57"),
    );

    let module = NetworkModule::with_runner(Arc::new(mock));
    let issues = module.scan(None).await.unwrap();

    let dns_issue = issues.iter().find(|i| i.id == "net_dns_failure");
    assert!(dns_issue.is_some());
    let dns_issue = dns_issue.unwrap();
    assert_eq!(dns_issue.severity, Severity::Critical);
    assert_eq!(dns_issue.benefit, Some(RepairBenefit::Internet));
    // ipconfig /registerdns refreshes the DHCP leases and registers this
    // PC's own names with its DNS server; it re-registers no resolver.
    assert!(!dns_issue.recommended_fix.contains("resolver"));
    assert!(
        dns_issue
            .recommended_fix
            .contains("refresh the DHCP leases")
    );
}

/// [`ADAPTERS_SCRIPT`] on a German Windows 11: one wired adapter,
/// switched on and up, with a DHCP lease. LAN address replaced.
fn real_adapters() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_adapters.bin"
    ))
}

/// The same adapter after its DHCP request went unanswered.
fn apipa_adapters() -> String {
    real_adapters().replace("192.168.1.10", "169.254.83.107")
}

const ETHERNET_GUID: &str = "{E9CE66A4-C563-4C8B-B099-1206C25056CE}";
const WLAN_GUID: &str = "{7D6A3B1C-0000-0000-0000-000000000001}";
const SECOND_ETH_GUID: &str = "{7D6A3B1C-0000-0000-0000-000000000002}";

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

#[test]
fn adapters_are_read_as_captured() {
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
}

#[test]
fn only_an_unanswered_dhcp_request_is_a_failure() {
    // `dhcp|addresses|name` of an adapter that is up.
    let adapter = |line: &str| parse_adapters(&format!("{{A}}|Up|Up|{line}")).remove(0);
    // Set by hand, e.g. a direct cable to a camera or a NAS.
    assert!(!adapter("Disabled|169.254.10.20|Ethernet 2").dhcp_failed());
    // A real lease next to the stand-in address.
    assert!(!adapter("Enabled|169.254.1.1,192.168.1.20|WLAN").dhcp_failed());
    // No address at all is not the 169.254 case this check is about.
    assert!(!adapter("Enabled||WLAN").dhcp_failed());

    let odd_phys = parse_physical_adapters("{A}|Up|Up|Enabled|169.254.1.1|LAN | Dock").remove(0);
    assert_eq!(odd_phys.name, "LAN | Dock");
    assert!(odd_phys.dhcp_failed());
    assert_eq!(no_dhcp_issue_id(&odd_phys), "net_no_dhcp_a");
}

#[test]
fn colliding_adapter_names_get_distinct_issue_ids() {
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
}

#[tokio::test]
async fn colliding_adapter_names_repair_targets_exact_broken_adapter() {
    // Healthy "Ethernet 2" appears first; broken "Ethernet-2" appears second.
    let before = format!(
        "{ETHERNET_GUID}|Up|Up|Enabled|192.168.1.10|Ethernet 2\r\n\
         {SECOND_ETH_GUID}|Disabled|Down|||Ethernet-2\r\n"
    );
    let after = format!(
        "{ETHERNET_GUID}|Up|Up|Enabled|192.168.1.10|Ethernet 2\r\n\
         {SECOND_ETH_GUID}|Up|Up|Enabled|192.168.1.20|Ethernet-2\r\n"
    );
    let mock = enable_mock(before, CmdOutput::ok(""), after);
    let id = format!("net_adapter_disabled_{}", guid_slug(SECOND_ETH_GUID));
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix(&id, None)
        .await
        .unwrap();
    assert!(msg.contains("'Ethernet-2' is switched on again"), "{msg}");
    let enable = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("Enable-NetAdapter"))
        .unwrap();
    assert!(
        enable.contains(&format!("InterfaceGuid -eq '{SECOND_ETH_GUID}'")),
        "{enable}"
    );
}

fn offline_mock(adapters: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("Get-NetAdapter", CmdOutput::ok(adapters));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    mock
}

#[tokio::test]
async fn a_healthy_adapter_is_not_a_finding() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, resolved());
    let issues = NetworkModule::with_runner(Arc::new(mock.clone()))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_no_dhcp_")));
    assert!(!issues.iter().any(|i| i.id.starts_with("net_adapter_")));
    // The addresses and the switched-off adapters come from one
    // PowerShell start; they were two (#282).
    let queries = mock
        .executed()
        .iter()
        .filter(|c| c.contains("Get-NetAdapter"))
        .count();
    assert_eq!(queries, 1, "{:?}", mock.executed());
}

#[tokio::test]
async fn no_dhcp_answer_replaces_the_stack_reset() {
    let issues = NetworkModule::with_runner(Arc::new(offline_mock(apipa_adapters())))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == ethernet_no_dhcp_id())
        .expect("the adapter got no address");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.is_selected);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(issue.technical_details.contains("169.254.83.107"));
    assert!(
        !issues.iter().any(|i| i.id == "net_offline_warning"),
        "a Winsock reset cannot hand out an address"
    );
}

#[tokio::test]
async fn without_an_adapter_finding_the_offline_warning_stays() {
    let issues = NetworkModule::with_runner(Arc::new(offline_mock(real_adapters())))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == "net_offline_warning")
        .expect("nothing answers");
    assert!(
        issue.advice_only && !issue.is_selected,
        "a stack reset cannot bring back a router"
    );
}

#[tokio::test]
async fn a_second_adapter_without_dhcp_is_only_information() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(
        "Get-NetAdapter",
        CmdOutput::ok(format!(
            "{}{SECOND_ETH_GUID}|Up|Up|Enabled|169.254.7.7|Ethernet 2\r\n",
            real_adapters()
        )),
    );
    mock.add_response(PROBE, resolved());
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    let id = format!("net_no_dhcp_{}", guid_slug(SECOND_ETH_GUID));
    let issue = issues.iter().find(|i| i.id == id).unwrap();
    assert_eq!(issue.severity, Severity::Info);
    assert!(!issue.is_selected, "the PC is online through 'Ethernet'");
}

/// The adapter query answers `before` until `ipconfig` ran, then `after`.
fn renew_mock(before: String, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("Get-NetAdapter", CmdOutput::ok(before));
    mock.add_response("ipconfig.exe", CmdOutput::ok(""));
    mock.add_response_after("ipconfig.exe", "Get-NetAdapter", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn a_renewed_lease_is_read_back() {
    let mock = renew_mock(apipa_adapters(), real_adapters());
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix(&ethernet_no_dhcp_id(), None)
        .await
        .unwrap();
    assert!(msg.contains("192.168.1.10"), "{msg}");
    assert!(
        mock.executed()
            .contains(&"ipconfig.exe /renew Ethernet".to_string())
    );
}

#[tokio::test]
async fn a_renew_nobody_answered_is_a_failure() {
    let mock = renew_mock(apipa_adapters(), apipa_adapters());
    let err = NetworkModule::with_runner(Arc::new(mock))
        .fix(&ethernet_no_dhcp_id(), None)
        .await
        .unwrap_err();
    assert!(err.contains("no DHCP server answered"), "{err}");
}

/// `reg query ...\Connections` on a machine without a WinHTTP proxy.
fn real_winhttp_direct() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_winhttp_direct.bin"
    ))
}

/// The same `reg` output with a proxy set (and explicit access-type flags).
///
/// Constructed: setting a proxy needs elevation and changes the machine.
/// The header is the captured value's; access type 3 (`0x01 | 0x02`) is a
/// named proxy, and the proxy and the bypass list follow as length and text,
/// the shape `netsh winhttp set proxy` writes.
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
    let keys = crate::utils::registry::parse_reg_query(reg_output);
    winhttp_proxy(&crate::utils::registry::find(&keys, WINHTTP_KEY, "WinHttpSettings")?.data)
}

#[test]
fn the_captured_direct_connection_has_no_proxy() {
    let keys = crate::utils::registry::parse_reg_query(&real_winhttp_direct());
    assert!(crate::utils::registry::find(&keys, WINHTTP_KEY, "WinHttpSettings").is_some());
    assert_eq!(winhttp_value(&real_winhttp_direct()), None);
}

#[test]
fn a_direct_connection_with_stale_proxy_string_is_ignored() {
    // flags = 1 (PROXY_TYPE_DIRECT) with a leftover proxy string at offset 12.
    let stale = winhttp_with_flags(1, "stale.corp:8080", "<local>");
    assert_eq!(winhttp_value(&stale), None);
}

#[test]
fn proxy_and_bypass_list_are_read() {
    let proxy = winhttp_value(&winhttp_with_proxy("proxy.corp:8080", "<local>")).unwrap();
    assert_eq!(proxy.server, "proxy.corp:8080");
    assert_eq!(proxy.bypass.as_deref(), Some("<local>"));
    assert_eq!(
        proxy.restore_command(),
        "netsh winhttp set proxy proxy-server=\"proxy.corp:8080\" bypass-list=\"<local>\""
    );

    let bare = winhttp_value(&winhttp_with_proxy("127.0.0.1:8888", "")).unwrap();
    assert_eq!(bare.bypass, None);
    assert_eq!(
        bare.restore_command(),
        "netsh winhttp set proxy proxy-server=\"127.0.0.1:8888\""
    );
}

#[test]
fn the_real_probe_tells_an_open_port_from_a_closed_one() {
    // Loopback only: nothing leaves the machine.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().to_string();
    assert_eq!(real_proxy_probe()(&open), Ok(()));
    drop(listener);
    assert!(real_proxy_probe()(&open).is_err());
}

#[test]
fn every_endpoint_of_a_proxy_list_is_named_once() {
    assert_eq!(proxy_endpoints("proxy:8080"), ["proxy:8080"]);
    assert_eq!(proxy_endpoints("http://proxy/"), ["proxy:80"]);
    assert_eq!(proxy_endpoints("HTTP://proxy:8080/"), ["proxy:8080"]);
    assert_eq!(proxy_endpoints("HTTPS://proxy/"), ["proxy:80"]);
    assert_eq!(proxy_endpoints("[::1]"), ["[::1]:80"]);
    assert_eq!(proxy_endpoints("[::1]:8080"), ["[::1]:8080"]);
    assert!(proxy_is_on_this_pc("[::1]"));
    assert!(proxy_is_on_this_pc("HTTP://[::1]:8080"));
    assert_eq!(
        proxy_endpoints("http=a:3128;https=b:8443"),
        ["a:3128", "b:8443"]
    );
    assert_eq!(proxy_endpoints("http=a:3128;https=a:3128"), ["a:3128"]);
    assert!(proxy_endpoints(";").is_empty());
}

/// A healthy machine whose WinHTTP value is `winhttp`, with a proxy
/// probe that answers `probe` and records what it was asked.
async fn scan_winhttp(winhttp: String, probe: Result<(), String>) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("reg.exe", CmdOutput::ok(winhttp));
    mock.add_response(PROBE, resolved());
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let module = NetworkModule::with_runner(Arc::new(mock)).with_proxy_probe(Arc::new(
        move |endpoint: &str| {
            log.lock().unwrap().push(endpoint.to_string());
            probe.clone()
        },
    ));
    let issues = module.scan(None).await.unwrap();
    let asked = asked.lock().unwrap().clone();
    (issues, asked)
}

#[tokio::test]
async fn a_direct_connection_is_not_probed() {
    let (issues, asked) = scan_winhttp(real_winhttp_direct(), Ok(())).await;
    assert!(!issues.iter().any(|i| i.id == "net_winhttp_proxy_dead"));
    assert!(asked.is_empty());
}

#[tokio::test]
async fn a_proxy_that_answers_is_left_alone() {
    let (issues, asked) =
        scan_winhttp(winhttp_with_proxy("proxy.corp:8080", "<local>"), Ok(())).await;
    assert!(!issues.iter().any(|i| i.id == "net_winhttp_proxy_dead"));
    assert_eq!(asked, ["proxy.corp:8080"]);
}

#[tokio::test]
async fn a_proxy_nobody_answers_at_is_a_finding() {
    let (issues, asked) = scan_winhttp(
        winhttp_with_proxy("http=127.0.0.1:8888;https=127.0.0.1:8889", ""),
        Err("connection refused".to_string()),
    )
    .await;
    assert_eq!(asked, ["127.0.0.1:8888", "127.0.0.1:8889"]);
    let issue = issues
        .iter()
        .find(|i| i.id == "net_winhttp_proxy_dead")
        .expect("no endpoint answered");
    assert!(issue.title.contains("127.0.0.1:8888"));
    assert_eq!(issue.benefit, Some(RepairBenefit::Updates));
    assert!(
        issue
            .technical_details
            .contains("127.0.0.1:8889: connection refused")
    );
}

/// `reg` answers `before` until the reset ran, then `after`; the reset
/// itself answers `reset`.
fn winhttp_repair(before: String, reset: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe", CmdOutput::ok(before));
    mock.add_response("reset proxy", reset);
    mock.add_response_after("reset proxy", "reg.exe", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn a_reset_proxy_is_read_back_and_can_be_put_back() {
    let mock = winhttp_repair(
        winhttp_with_proxy("proxy.corp:8080", "<local>"),
        CmdOutput::ok(""),
        real_winhttp_direct(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap();
    assert!(
        msg.contains("bypass-list=\"<local>\""),
        "the message has to say how to undo it: {msg}"
    );
    assert!(
        mock.executed()
            .contains(&"netsh.exe winhttp reset proxy".to_string())
    );
}

#[tokio::test]
async fn a_proxy_that_comes_back_is_a_failure() {
    let proxy = winhttp_with_proxy("proxy.corp:8080", "");
    let mock = winhttp_repair(proxy.clone(), CmdOutput::ok(""), proxy);
    let err = NetworkModule::with_runner(Arc::new(mock))
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap_err();
    assert!(err.contains("still points at proxy.corp:8080"), "{err}");
}

#[tokio::test]
async fn a_refused_reset_says_what_netsh_said() {
    let proxy = winhttp_with_proxy("proxy.corp:8080", "");
    let refused =
        CmdOutput::with_output(1, "Error writing proxy settings. (5) Access is denied.", "");
    let mock = winhttp_repair(proxy.clone(), refused, proxy);
    let err = NetworkModule::with_runner(Arc::new(mock))
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap_err();
    assert!(err.contains("Access is denied"), "{err}");
}

#[tokio::test]
async fn a_winsock_finding_waits_to_be_ticked_and_needs_a_restart() {
    let catalog = catalog_naming(
        r"Catalog_Entries64\000000000001",
        r"C:\Program Files\GoneVPN\gone_lsp.dll",
    );
    let (issues, _) = scan_winsock(CmdOutput::ok(catalog)).await;
    let issue = issues
        .iter()
        .find(|i| i.id == "net_winsock_corrupt")
        .unwrap();
    assert!(!issue.is_selected);
    assert!(issue.requires_reboot);
    assert_eq!(issue.risk_score, RiskScore::High);
}

#[tokio::test]
async fn the_winsock_repair_leaves_the_ip_settings_alone() {
    let mock = MockCommandRunner::new();
    mock.add_response("netsh.exe", CmdOutput::ok(""));
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix("net_winsock_corrupt", None)
        .await
        .unwrap();
    assert!(msg.contains("restart"), "{msg}");
    assert_eq!(mock.executed(), ["netsh.exe winsock reset"]);
}

#[tokio::test]
async fn a_refused_winsock_reset_is_a_failure() {
    let mock = MockCommandRunner::new();
    mock.add_response("netsh.exe", CmdOutput::with_output(1, "", "denied"));
    let err = NetworkModule::with_runner(Arc::new(mock))
        .fix("net_winsock_corrupt", None)
        .await
        .unwrap_err();
    assert!(
        err.contains("exit code Some(1)") && err.contains("denied"),
        "{err}"
    );
}

#[tokio::test]
async fn being_offline_is_never_repaired() {
    let mock = MockCommandRunner::with_default_success();
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix("net_offline_warning", None)
        .await
        .unwrap_err();
    assert!(err.contains("Unknown issue id"), "{err}");
    assert!(mock.executed().is_empty());
}

/// `reg query` of the user's Internet Settings, as captured: no proxy.
fn real_internet_settings() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_internet_settings.bin"
    ))
}

/// The same with the proxy switched on and pointed at `server`, as the
/// Settings app writes it.
fn internet_settings_with_proxy(server: &str) -> String {
    real_internet_settings().replace(
        "    ProxyEnable    REG_DWORD    0x0\r\n",
        &format!(
            "    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    {server}\r\n"
        ),
    )
}

async fn scan_user_proxy(settings: String, probe: Result<(), String>) -> Vec<Issue> {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("reg.exe", CmdOutput::ok(settings));
    mock.add_response(PROBE, resolved());
    NetworkModule::with_runner(Arc::new(mock))
        .with_proxy_probe(Arc::new(move |_: &str| probe.clone()))
        .scan(None)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_captured_settings_have_no_proxy() {
    let issues = scan_user_proxy(real_internet_settings(), Err("x".into())).await;
    assert!(!issues.iter().any(|i| i.id == "net_proxy_active"));
}

#[tokio::test]
async fn a_company_proxy_that_answers_is_left_alone() {
    let issues =
        scan_user_proxy(internet_settings_with_proxy("proxy.school:3128"), Ok(())).await;
    assert!(!issues.iter().any(|i| i.id == "net_proxy_active"));
}

#[tokio::test]
async fn a_proxy_nothing_answers_at_is_a_finding() {
    let issues = scan_user_proxy(
        internet_settings_with_proxy("127.0.0.1:8888"),
        Err("connection refused".to_string()),
    )
    .await;
    let issue = issues
        .iter()
        .find(|i| i.id == "net_proxy_active")
        .expect("nothing answers at the proxy");
    assert!(issue.title.contains("127.0.0.1:8888"));
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
    assert!(
        issue
            .technical_details
            .contains("127.0.0.1:8888: connection refused")
    );
}

fn user_proxy_repair(export: CmdOutput, write: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(internet_settings_with_proxy("127.0.0.1:8888")),
    );
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("reg.exe add", write);
    mock.add_response_after("reg.exe add", "reg.exe query", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn switching_the_proxy_off_is_backed_up_and_read_back() {
    let backups = TempDir::new("net_proxy_ok");
    let mock = user_proxy_repair(
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_proxy_active", None)
        .await
        .unwrap();
    assert!(
        msg.contains("127.0.0.1:8888") && msg.contains("Settings"),
        "{msg}"
    );
    let executed = mock.executed();
    let export = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .expect("registry backup must run before disabling proxy");
    let add = executed
        .iter()
        .position(|c| {
            c.contains(
                r"add HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings /v ProxyEnable /t REG_DWORD /d 0 /f",
            )
        })
        .unwrap();
    assert!(export < add, "{executed:?}");
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn user_proxy_backup_failure_aborts_without_modifying_registry() {
    let backups = TempDir::new("net_proxy_backup_fail");
    let mock = user_proxy_repair(
        CmdOutput::with_output(1, "", "FEHLER"),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_proxy_active", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(
        !mock.executed().iter().any(|c| c.contains("reg.exe add")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn user_proxy_repair_skips_backup_when_disabled() {
    let backups = TempDir::new("net_proxy_no_backup");
    let mock = user_proxy_repair(
        CmdOutput::with_output(1, "", "should not run"),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix("net_proxy_active", None)
        .await
        .unwrap();
    assert!(msg.contains("switched off"), "{msg}");
    assert!(
        !mock.executed().iter().any(|c| c.starts_with("reg.exe export")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn a_proxy_that_stays_on_is_a_failure() {
    let backups = TempDir::new("net_proxy_stays");
    let mock = user_proxy_repair(
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        internet_settings_with_proxy("127.0.0.1:8888"),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_proxy_active", None)
        .await
        .unwrap_err();
    assert!(err.contains("still switched on"), "{err}");
}

#[tokio::test]
async fn a_refused_write_is_a_failure() {
    let backups = TempDir::new("net_proxy_refused");
    let mock = user_proxy_repair(
        CmdOutput::ok(""),
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
        real_internet_settings(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_proxy_active", None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be switched off"), "{err}");
}

/// The captured adapter switched off, as Windows reports it then:
/// `Disabled` and `Down`, and no IPv4 interface. Constructed, since
/// switching it off cuts the machine off. That the script prints the
/// line with both IPv4 fields empty and still ends with exit code 0 was
/// seen on 2026-11-13 with an interface index no IP interface has.
fn switched_off_adapters() -> String {
    real_adapters().replace("|Up|Up|Enabled|192.168.1.10|", "|Disabled|Down|||")
}

/// A second adapter, Wi-Fi, switched off: a line of the adapter query.
const WLAN_OFF: &str = "{7D6A3B1C-0000-0000-0000-000000000001}|Disabled|Down|||WLAN\r\n";

/// What the mock matches the adapter query by, and none of the scripts
/// that only look an adapter up (`Get-NetAdapter -Physical | Where-Object`).
const PHYSICAL: &str = "$_.AdminStatus";

#[test]
fn physical_adapters_are_read_as_captured() {
    let adapters = parse_physical_adapters(&real_adapters());
    assert_eq!(
        adapters,
        vec![PhysicalAdapter {
            guid: ETHERNET_GUID.to_string(),
            status: "Up".to_string(),
            admin_status: "Up".to_string(),
            dhcp: true,
            addresses: vec!["192.168.1.10".to_string()],
            name: "Ethernet".to_string(),
        }]
    );
    assert!(!adapters[0].switched_off());
    let off = parse_physical_adapters(&switched_off_adapters());
    assert!(off[0].switched_off());
    assert!(!off[0].dhcp && off[0].addresses.is_empty());
    // Only an adapter that is up has an address to judge.
    assert!(parse_adapters(&switched_off_adapters()).is_empty());
    // A line without a GUID in front is no adapter.
    assert!(parse_physical_adapters("Ethernet|Enabled|192.168.1.10").is_empty());
    let odd = parse_physical_adapters("{A}|Disabled|Down|||LAN | Dock");
    assert_eq!(odd[0].name, "LAN | Dock");
}

/// Offline, with `physical` as the physical adapters.
fn adapter_off_mock(physical: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(physical));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    mock
}

#[tokio::test]
async fn a_switched_off_adapter_explains_being_offline() {
    let issues =
        NetworkModule::with_runner(Arc::new(adapter_off_mock(switched_off_adapters())))
            .scan(None)
            .await
            .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == ethernet_disabled_id())
        .expect("the only adapter is switched off");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.is_selected);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(
        !issues.iter().any(|i| i.id == "net_offline_warning"),
        "the router is not the fault: {issues:?}"
    );
}

#[tokio::test]
async fn a_switched_on_adapter_is_not_a_finding() {
    let issues = NetworkModule::with_runner(Arc::new(adapter_off_mock(real_adapters())))
        .scan(None)
        .await
        .unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id.starts_with("net_adapter_disabled_"))
    );
    assert!(issues.iter().any(|i| i.id == "net_offline_warning"));
}

#[tokio::test]
async fn a_second_switched_off_adapter_is_only_information() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(
        PHYSICAL,
        CmdOutput::ok(format!("{}{WLAN_OFF}", real_adapters())),
    );
    mock.add_response(PROBE, resolved());
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == wlan_disabled_id())
        .unwrap();
    assert_eq!(issue.severity, Severity::Info);
    assert!(!issue.is_selected, "the PC is online through 'Ethernet'");
}

/// The adapter list answers `before` until the adapter was switched on,
/// then `after`.
fn enable_mock(before: String, enable: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(before));
    mock.add_response("Enable-NetAdapter", enable);
    mock.add_response_after("Enable-NetAdapter", PHYSICAL, CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn switching_an_adapter_on_is_read_back() {
    let mock = enable_mock(switched_off_adapters(), CmdOutput::ok(""), real_adapters());
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .fix(&ethernet_disabled_id(), None)
        .await
        .unwrap();
    assert!(msg.contains("'Ethernet' is switched on again"), "{msg}");
    let enable = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("Enable-NetAdapter"))
        .unwrap();
    assert!(
        enable.contains(&format!("InterfaceGuid -eq '{ETHERNET_GUID}'")),
        "{enable}"
    );
}

#[tokio::test]
async fn an_adapter_that_stays_off_is_a_failure() {
    let mock = enable_mock(
        switched_off_adapters(),
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
        switched_off_adapters(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .fix(&ethernet_disabled_id(), None)
        .await
        .unwrap_err();
    assert!(
        err.contains("still switched off") && err.contains("Zugriff verweigert"),
        "{err}"
    );
}

/// `reg query` of every interface's TCP/IP settings on the capture
/// machine: no DNS server typed in anywhere.
fn real_tcpip_interfaces() -> String {
    crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/reg_query_tcpip_interfaces.bin"
    ))
}

/// The same with `servers` typed in on the wired adapter, as the network
/// settings or `Set-DnsClientServerAddress` write them.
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

/// What `Resolve-DnsName -Server` printed for a server nobody answers at
/// (192.0.2.1), on a German Windows: exit 1.
fn server_timeout() -> CmdOutput {
    CmdOutput::with_output(
        1,
        crate::utils::decode::decode_output(include_bytes!(
            "../../../tests/fixtures/console/powershell_resolve_dns_server_timeout_de.bin"
        )),
        "",
    )
}

/// And for the router's DNS server, which answered.
fn server_answers() -> CmdOutput {
    CmdOutput::ok(crate::utils::decode::decode_output(include_bytes!(
        "../../../tests/fixtures/console/powershell_resolve_dns_server.bin"
    )))
}

/// What the mock matches a probe of one server by.
const SERVER_PROBE: &str = "-Server '";

#[test]
fn static_dns_servers_are_read_per_interface() {
    let keys = |text: String| crate::utils::registry::parse_reg_query(&text);
    assert!(static_dns_servers(&keys(real_tcpip_interfaces()), ETHERNET_GUID).is_empty());
    let two = keys(tcpip_with_static_dns("10.0.0.53,10.0.0.54"));
    assert_eq!(
        static_dns_servers(&two, ETHERNET_GUID),
        ["10.0.0.53", "10.0.0.54"]
    );
    // Another interface's key says nothing about this one.
    assert!(static_dns_servers(&two, "{185843A9-23F8-4934-A3C7-D269404861F5}").is_empty());
}

#[test]
fn only_a_timeout_means_a_server_is_dead() {
    assert!(server_timed_out(&server_timeout()));
    assert!(!server_timed_out(&server_answers()));
    // The server answered that the name does not exist.
    assert!(!server_timed_out(&not_resolved()));
    assert!(!server_timed_out(&CmdOutput::failed(1, "")));
}

/// Online by address, the wired adapter up with `tcpip`, every server
/// probe answering `probe`.
fn static_dns_mock(tcpip: String, probe: CmdOutput, ping: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response("reg.exe query HKLM\\SYSTEM", CmdOutput::ok(tcpip));
    mock.add_response("reg.exe", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response(SERVER_PROBE, probe);
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", ping);
    mock
}

fn ping_answers() -> CmdOutput {
    CmdOutput::ok("Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57")
}

#[tokio::test]
async fn dns_servers_nobody_answers_at_are_a_finding() {
    let mock = static_dns_mock(
        tcpip_with_static_dns("10.0.0.53,10.0.0.54"),
        server_timeout(),
        ping_answers(),
    );
    let issues = NetworkModule::with_runner(Arc::new(mock.clone()))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == ethernet_dead_dns_id())
        .expect("neither server answers");
    assert!(issue.is_selected);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(
        issue
            .technical_details
            .contains("NameServer: 10.0.0.53,10.0.0.54"),
        "{}",
        issue.technical_details
    );
    assert!(
        !issues.iter().any(|i| i.id == "net_dns_failure"),
        "flushing the cache cannot help: {issues:?}"
    );
    let probes: Vec<String> = mock
        .executed()
        .into_iter()
        .filter(|c| c.contains(SERVER_PROBE))
        .collect();
    assert_eq!(probes.len(), 2);
    assert!(probes[1].contains("-Server '10.0.0.54'"), "{}", probes[1]);
}

#[tokio::test]
async fn a_server_that_answers_is_left_alone() {
    let mock = static_dns_mock(
        tcpip_with_static_dns("1.1.1.1"),
        server_answers(),
        ping_answers(),
    );
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id.starts_with("net_static_dns_dead_"))
    );
}

#[tokio::test]
async fn dns_servers_are_not_judged_while_nothing_answers() {
    // A router that is off answers neither DNS nor ping; the servers
    // typed in may be fine.
    let mock = static_dns_mock(
        tcpip_with_static_dns("1.1.1.1"),
        server_timeout(),
        CmdOutput::failed(1, ""),
    );
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id.starts_with("net_static_dns_dead_"))
    );
}

/// #256: a VPN that keeps DNS in its tunnel, or a network that lets only
/// DNS over HTTPS through. The servers typed in do not answer when asked
/// directly, and names resolve: no finding, and the servers are not even
/// asked.
#[tokio::test]
async fn dns_servers_are_not_judged_while_names_resolve() {
    let mock = static_dns_mock(
        tcpip_with_static_dns("10.0.0.53,10.0.0.54"),
        server_timeout(),
        ping_answers(),
    );
    // Asked before the `not_resolved` of the mock above.
    let resolving = MockCommandRunner::new();
    resolving.add_response(SERVER_PROBE, server_timeout());
    resolving.add_response(PROBE, resolved());
    let runner = Arc::new(FirstThen(resolving.clone(), mock.clone()));

    let issues = NetworkModule::with_runner(runner).scan(None).await.unwrap();
    assert!(
        !issues
            .iter()
            .any(|i| i.id.starts_with("net_static_dns_dead_")),
        "{issues:?}"
    );
    assert!(
        !resolving
            .executed()
            .iter()
            .any(|c| c.contains(SERVER_PROBE)),
        "{:?}",
        resolving.executed()
    );
}

/// Answers from the first runner where it knows an answer, else from the
/// second.
struct FirstThen(MockCommandRunner, MockCommandRunner);

#[async_trait::async_trait]
impl CommandRunner for FirstThen {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        match self.0.run(program, args, timeout).await {
            Ok(out) => Ok(out),
            Err(_) => self.1.run(program, args, timeout).await,
        }
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<Sender<String>>,
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, timeout).await
    }
}

/// A finding kept from an earlier scan, ticked, while names resolve: the
/// repair leaves the servers the user set.
#[tokio::test]
async fn the_dns_reset_changes_nothing_while_names_resolve() {
    let backups = TempDir::new("net_dnsresolves");
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(tcpip_with_static_dns("10.0.0.53")),
    );
    mock.add_response(PROBE, resolved());
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&ethernet_dead_dns_id(), None)
        .await
        .unwrap();
    assert!(msg.contains("nothing was changed"), "{msg}");
    let executed = mock.executed();
    assert!(
        !executed
            .iter()
            .any(|c| c.contains("ResetServerAddresses") || c.contains("reg.exe export")),
        "{executed:?}"
    );
}

/// The servers are typed in until the reset ran, then `after`.
fn dns_reset_mock(export: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(tcpip_with_static_dns("10.0.0.53")),
    );
    mock.add_response_after(
        "ResetServerAddresses",
        "reg.exe query",
        CmdOutput::ok(after),
    );
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("ResetServerAddresses", CmdOutput::ok(""));
    // Names resolve once the servers are the router's again.
    mock.add_response(PROBE, not_resolved());
    mock.add_response_after("ResetServerAddresses", PROBE, resolved());
    mock
}

#[tokio::test]
async fn the_dns_reset_is_backed_up_and_read_back() {
    let backups = TempDir::new("net_dnsreset");
    let mock = dns_reset_mock(CmdOutput::ok(""), real_tcpip_interfaces());
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&ethernet_dead_dns_id(), None)
        .await
        .unwrap();
    assert!(
        msg.contains("-ServerAddresses 10.0.0.53"),
        "the message has to say how to undo it: {msg}"
    );
    let executed = mock.executed();
    let export = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .unwrap();
    let reset = executed
        .iter()
        .position(|c| c.contains("ResetServerAddresses"))
        .unwrap();
    assert!(export < reset, "{executed:?}");
    assert!(executed[export].contains(&format!(r"Interfaces\{ETHERNET_GUID}")));
    assert!(executed[reset].contains(&format!("InterfaceGuid -eq '{ETHERNET_GUID}'")));
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn a_failed_backup_changes_nothing() {
    let backups = TempDir::new("net_dnsbackup");
    let mock = dns_reset_mock(
        CmdOutput::with_output(1, "", "FEHLER"),
        real_tcpip_interfaces(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&ethernet_dead_dns_id(), None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("ResetServerAddresses"))
    );
}

#[tokio::test]
async fn servers_that_stay_are_a_failure() {
    let backups = TempDir::new("net_dnsstays");
    let mock = dns_reset_mock(CmdOutput::ok(""), tcpip_with_static_dns("10.0.0.53"));
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&ethernet_dead_dns_id(), None)
        .await
        .unwrap_err();
    assert!(err.contains("still uses 10.0.0.53"), "{err}");
}

/// What a scan of `mock` tells the window it left unchecked, after one
/// that left a note of its own.
async fn notes_after(runner: impl CommandRunner + 'static) -> Vec<String> {
    let module = NetworkModule::with_runner(Arc::new(runner))
        .with_proxy_probe(Arc::new(|_: &str| Err("connection refused".to_string())));
    module.not_checked.push("From the scan before.");
    module.scan(None).await.unwrap();
    module.not_checked()
}

/// #338: what could not be asked was a step text, gone when the check
/// finished. The window is told, once per part.
#[tokio::test]
async fn what_could_not_be_asked_is_told_to_the_window() {
    let refused = || CmdOutput::failed(5, "Access is denied.");
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, refused());
    mock.add_response(PHYSICAL, refused());
    mock.add_response(PROBE, CmdOutput::failed(1, ""));
    mock.add_response("ping.exe", ping_answers());
    mock.add_response("reg.exe", refused());
    assert_eq!(
        notes_after(mock).await,
        [
            ADAPTERS_NOT_CHECKED,
            RESOLVER_NOT_CHECKED,
            PROXY_NOT_CHECKED,
            WINHTTP_NOT_CHECKED,
            WINSOCK_NOT_CHECKED
        ]
    );

    // Names do not resolve, and the DNS servers set on the adapters
    // cannot be read.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response(r"Tcpip\Parameters\Interfaces", refused());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    assert_eq!(notes_after(mock).await, [DNS_SERVERS_NOT_CHECKED]);

    // A catalog that does not come back in time.
    let mock = MockCommandRunner::new();
    mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    assert_eq!(
        notes_after(CatalogTimesOut(mock.clone())).await,
        [WINSOCK_NOT_CHECKED]
    );
    // The scan log says so too, with the reason.
    let (tx, mut rx) = tokio::sync::mpsc::channel(200);
    NetworkModule::with_runner(Arc::new(CatalogTimesOut(mock)))
        .scan(Some(tx))
        .await
        .unwrap();
    let mut reasons = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        if progress.current_step == "Winsock catalog not checked" {
            reasons.push(progress.log_message.unwrap_or_default());
        }
    }
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert_eq!(
        reasons[0],
        "The Winsock catalog could not be read: Command 'reg.exe' timed out after 10s",
    );
}

/// `.0`, except that `reg query` of the Winsock catalog does not come
/// back in time.
struct CatalogTimesOut(MockCommandRunner);

#[async_trait::async_trait]
impl CommandRunner for CatalogTimesOut {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        limit: Duration,
    ) -> Result<CmdOutput, String> {
        if args.iter().any(|arg| arg.contains(CATALOG)) {
            return Err(crate::utils::cmd::timed_out(program, limit));
        }
        self.0.run(program, args, limit).await
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        log_tx: Option<Sender<String>>,
        limit: Duration,
    ) -> Result<CmdOutput, String> {
        self.0.run_streaming(program, args, log_tx, limit).await
    }
}

/// A check that got through everything leaves no note, and takes the
/// last scan's back. A proxy that is not judged because nothing at all
/// is reachable is no note either: the finding says the PC is offline.
#[tokio::test]
async fn a_check_that_got_through_everything_leaves_no_note() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    let notes = notes_after(mock).await;
    assert!(notes.is_empty(), "{notes:?}");

    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
    mock.add_response(
        "reg.exe",
        CmdOutput::ok(internet_settings_with_proxy("proxy.school:3128")),
    );
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    let notes = notes_after(mock).await;
    assert!(notes.is_empty(), "{notes:?}");
}

/// A scan of `mock`, with a proxy nothing answers at, and its steps.
async fn scan_with_steps(mock: MockCommandRunner) -> (Vec<Issue>, Vec<String>) {
    let (tx, mut rx) = tokio::sync::mpsc::channel(200);
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .with_proxy_probe(Arc::new(|_: &str| Err("connection refused".to_string())))
        .scan(Some(tx))
        .await
        .unwrap();
    let mut steps = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        steps.push(progress.current_step);
    }
    (issues, steps)
}

/// #272. With the router off nothing answers, a proxy included: that is
/// no reason to switch off the proxy of a school or company network. A
/// proxy on this PC itself is dead whatever the network does.
#[tokio::test]
async fn a_proxy_is_not_judged_while_nothing_is_reachable() {
    let offline = |registry: String| {
        let mock = MockCommandRunner::new();
        mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
        mock.add_response("reg.exe", CmdOutput::ok(registry));
        mock.add_response(PROBE, not_resolved());
        mock.add_response("ping.exe", CmdOutput::failed(1, ""));
        mock
    };

    let (issues, steps) =
        scan_with_steps(offline(internet_settings_with_proxy("proxy.school:3128"))).await;
    assert!(
        !issues.iter().any(|i| i.id == "net_proxy_active"),
        "{issues:?}"
    );
    assert!(issues.iter().any(|i| i.id == "net_offline_warning"));
    assert!(steps.iter().any(|s| s == "Proxy not judged"), "{steps:?}");

    let (issues, steps) =
        scan_with_steps(offline(winhttp_with_proxy("proxy.corp:8080", ""))).await;
    assert!(!issues.iter().any(|i| i.id == "net_winhttp_proxy_dead"));
    assert!(steps.iter().any(|s| s == "WinHTTP proxy not judged"));

    let (issues, _) =
        scan_with_steps(offline(internet_settings_with_proxy("127.0.0.1:8888"))).await;
    assert!(issues.iter().any(|i| i.id == "net_proxy_active"));

    assert!(proxy_is_on_this_pc("127.0.0.1:8888"));
    assert!(proxy_is_on_this_pc("http=localhost:8080;https=[::1]:8080"));
    assert!(!proxy_is_on_this_pc(
        "http=127.0.0.1:8080;https=proxy.corp:8080"
    ));
    assert!(!proxy_is_on_this_pc("192.168.1.5:3128"));
}

/// #272. Behind a Hyper-V switch or a network bridge the physical
/// adapter holds no address of its own, yet the PC is online: an adapter
/// switched off on purpose is no "this PC has no network" there.
#[tokio::test]
async fn an_adapter_is_not_the_only_one_while_names_resolve() {
    // The wired adapter up, with no IPv4 binding: the address is on the
    // virtual switch.
    let physical = format!(
        "{}{WLAN_OFF}",
        real_adapters().replace("|Enabled|192.168.1.10|", "|||")
    );
    assert!(!parse_adapters(&physical)[0].has_usable_address());
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(physical.clone()));
    mock.add_response(PROBE, resolved());
    let (issues, _) = scan_with_steps(mock).await;
    let wlan = issues
        .iter()
        .find(|i| i.id == wlan_disabled_id())
        .unwrap();
    assert_eq!(wlan.severity, Severity::Info);
    assert!(!wlan.is_selected);
    assert!(wlan.description.contains("connected without it"));

    // Names do not resolve, but 1.1.1.1 answers: connected as well.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(physical.clone()));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", ping_answers());
    let (issues, _) = scan_with_steps(mock).await;
    let wlan = issues
        .iter()
        .find(|i| i.id == wlan_disabled_id())
        .unwrap();
    assert!(!wlan.is_selected);

    // Nothing answers: the switched-off adapter is the only one that
    // could connect, and switching it on is ticked.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(physical));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    let (issues, _) = scan_with_steps(mock).await;
    let wlan = issues
        .iter()
        .find(|i| i.id == wlan_disabled_id())
        .unwrap();
    assert_eq!(wlan.severity, Severity::Warning);
    assert!(wlan.is_selected);

    // The adapter query failed and nothing else answers: no adapter is
    // known, so none is blamed and the scan says so.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::failed(1, "Access denied"));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    let (issues, steps) = scan_with_steps(mock).await;
    assert!(
        !issues.iter().any(|i| i.id.starts_with("net_adapter_")),
        "{issues:?}"
    );
    assert!(
        steps
            .iter()
            .any(|s| s == "The network adapters could not be read"),
        "{steps:?}"
    );
    assert!(issues.iter().any(|i| i.id == "net_offline_warning"));
}

/// #272. A probe that never asked the resolver is no "names do not
/// resolve": PowerShell that cannot start, or ends without the script's
/// line. One that ran out of time is, as a dead resolver makes it.
#[tokio::test]
async fn a_probe_that_did_not_run_is_no_dns_failure() {
    for probe in [
        Some(CmdOutput::failed(1, "")),
        Some(CmdOutput::with_output(0, "", "")),
        None,
    ] {
        let mock = MockCommandRunner::new();
        mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
        mock.add_response("Get-NetAdapter", CmdOutput::ok(real_adapters()));
        if let Some(probe) = probe {
            mock.add_response(PROBE, probe);
        }
        mock.add_response("ping.exe", ping_answers());
        mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
        let (issues, steps) = scan_with_steps(mock).await;
        assert!(issues.is_empty(), "{issues:?}");
        assert!(
            steps.iter().any(|s| s == "DNS name resolution not checked"),
            "{steps:?}"
        );
    }

    let (state, log) = NetworkModule::with_runner(Arc::new(TimesOut))
        .resolver_state()
        .await;
    assert_eq!(state, Some(false), "{log:?}");
}

/// A runner whose PowerShell never comes back in time.
struct TimesOut;

#[async_trait::async_trait]
impl CommandRunner for TimesOut {
    async fn run(&self, program: &str, _: &[&str], _: Duration) -> Result<CmdOutput, String> {
        Err(format!("Command '{program}' timed out after 20s"))
    }

    async fn run_streaming(
        &self,
        program: &str,
        args: &[&str],
        _: Option<Sender<String>>,
        limit: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, limit).await
    }
}

/// #272. A catalog that could not be read found no damage in it.
#[tokio::test]
async fn a_catalog_that_was_not_listed_is_not_a_damaged_one() {
    let mock = MockCommandRunner::new();
    mock.add_response(PROBE, resolved());
    mock.add_response(
        CATALOG,
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
    );
    let (issues, steps) = scan_with_steps(mock).await;
    assert!(!issues.iter().any(|i| i.id == "net_winsock_corrupt"));
    assert!(steps.iter().any(|s| s == "Winsock catalog not checked"));
}

#[tokio::test]
async fn the_dns_scripts_parse() {
    for script in [server_probe_script("10.0.0.53"), reset_dns_script("{A'B}")] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    }
}

#[tokio::test]
async fn the_adapter_scripts_parse() {
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(ADAPTERS_SCRIPT).await,
        0
    );
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&enable_adapter_script("{A'B}")).await,
        0
    );
}

#[tokio::test]
async fn the_resolver_probe_parses() {
    let script = dns_probe_script("dns.google");
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}
