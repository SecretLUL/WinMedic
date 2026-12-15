use super::adapters::{
    ADAPTERS_SCRIPT, adapter_off_issue_id, dead_dns_issue_id, enable_adapter_script, guid_slug,
    no_dhcp_issue_id,
};
use super::dns::{dns_probe_failure, dns_probe_script, reset_dns_script, server_probe_script};
use super::ncsi::{NCSI_ACTIVE_PROBING_VALUE, NCSI_INTERNET_KEY};
use super::nrpt::{NRPT_KEY, nrpt_issue_id};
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
        .filter(|c| c.contains("Get-NetAdapter -Physical"))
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
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.is_selected);
    assert_eq!(issue.benefit, Some(RepairBenefit::Updates));
    assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
    assert!(
        issue
            .technical_details
            .contains("127.0.0.1:8889: connection refused")
    );
}

#[tokio::test]
async fn remote_proxies_and_pac_are_medium_risk_and_not_auto_selected() {
    // 1. Remote user proxy (off-VPN corporate proxy) -> Medium, unticked.
    let remote_user_issues = scan_user_proxy(
        internet_settings_with_proxy("proxy.corp.example:8080"),
        Err("timed out".to_string()),
    )
    .await;
    let user_issue = remote_user_issues
        .iter()
        .find(|i| i.id == "net_proxy_active")
        .expect("dead remote user proxy should still be reported");
    assert_eq!(user_issue.risk_score, RiskScore::Medium);
    assert!(!user_issue.is_selected);

    // Mixed loopback + remote proxy list is not purely on this PC -> Medium, unticked.
    let mixed_user_issues = scan_user_proxy(
        internet_settings_with_proxy("http=127.0.0.1:8888;https=proxy.corp.example:8443"),
        Err("connection refused".to_string()),
    )
    .await;
    let mixed_issue = mixed_user_issues
        .iter()
        .find(|i| i.id == "net_proxy_active")
        .expect("dead mixed proxy should still be reported");
    assert_eq!(mixed_issue.risk_score, RiskScore::Medium);
    assert!(!mixed_issue.is_selected);

    // 2. Remote PAC AutoConfigURL -> Medium, unticked.
    let remote_pac_issues = scan_user_proxy(
        internet_settings_with_pac("https://pac.corp.example/proxy.pac"),
        Err("timed out".to_string()),
    )
    .await;
    let pac_issue = remote_pac_issues
        .iter()
        .find(|i| i.id == "net_autoconfig_url")
        .expect("dead remote PAC should still be reported");
    assert_eq!(pac_issue.risk_score, RiskScore::Medium);
    assert!(!pac_issue.is_selected);

    // 3. Remote WinHTTP proxy -> Medium, unticked.
    let (remote_winhttp_issues, _) = scan_winhttp(
        winhttp_with_proxy("proxy.corp.example:8080", "<local>"),
        Err("timed out".to_string()),
    )
    .await;
    let winhttp_issue = remote_winhttp_issues
        .iter()
        .find(|i| i.id == "net_winhttp_proxy_dead")
        .expect("dead remote WinHTTP proxy should still be reported");
    assert_eq!(winhttp_issue.risk_score, RiskScore::Medium);
    assert!(!winhttp_issue.is_selected);

    // Loopback proxies stay Low risk and auto-selected.
    let local_user_issues = scan_user_proxy(
        internet_settings_with_proxy("127.0.0.1:8888"),
        Err("connection refused".to_string()),
    )
    .await;
    let local_user = local_user_issues
        .iter()
        .find(|i| i.id == "net_proxy_active")
        .unwrap();
    assert_eq!(local_user.risk_score, RiskScore::Low);
    assert!(local_user.is_selected);

    let local_pac_issues = scan_user_proxy(
        internet_settings_with_pac("http://localhost:8888/proxy.pac"),
        Err("connection refused".to_string()),
    )
    .await;
    let local_pac = local_pac_issues
        .iter()
        .find(|i| i.id == "net_autoconfig_url")
        .unwrap();
    assert_eq!(local_pac.risk_score, RiskScore::Low);
    assert!(local_pac.is_selected);

    // WinHTTP scan omits the backup step when auto_backup_registry is false.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(
        "reg.exe",
        CmdOutput::ok(winhttp_with_proxy("127.0.0.1:8888", "")),
    );
    mock.add_response(PROBE, resolved());
    let no_backup_issues = NetworkModule::with_runner(Arc::new(mock))
        .backing_up_registry(false)
        .with_proxy_probe(Arc::new(|_: &str| Err("connection refused".to_string())))
        .scan(None)
        .await
        .unwrap();
    let no_backup = no_backup_issues
        .iter()
        .find(|i| i.id == "net_winhttp_proxy_dead")
        .unwrap();
    assert!(!no_backup.fix_steps.iter().any(|s| s.contains("Back up")));
}

/// `reg query` answers `before` until the reset ran, then `after`; `reg export`
/// answers `export` (writing a backup file on success); the reset itself
/// answers `reset`.
fn winhttp_repair(
    before: String,
    export: CmdOutput,
    reset: CmdOutput,
    after: String,
) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", CmdOutput::ok(before));
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("reset proxy", reset);
    mock.add_response_after("reset proxy", "reg.exe query", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn a_reset_proxy_is_backed_up_read_back_and_can_be_put_back() {
    let backups = TempDir::new("net_winhttp_ok");
    let mock = winhttp_repair(
        winhttp_with_proxy("proxy.corp:8080", "<local>"),
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        real_winhttp_direct(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap();
    assert!(
        msg.contains("bypass-list=\"<local>\""),
        "the message has to say how to undo it: {msg}"
    );
    let executed = mock.executed();
    let export_pos = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export") && c.contains(WINHTTP_KEY))
        .expect("registry backup of WINHTTP_KEY must run before resetting WinHTTP proxy");
    let reset_pos = executed
        .iter()
        .position(|c| c == "netsh.exe winhttp reset proxy")
        .expect("netsh winhttp reset proxy must run");
    assert!(export_pos < reset_pos, "{executed:?}");
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn winhttp_backup_failure_aborts_without_running_netsh() {
    let backups = TempDir::new("net_winhttp_backup_fail");
    let mock = winhttp_repair(
        winhttp_with_proxy("proxy.corp:8080", "<local>"),
        CmdOutput::with_output(1, "", "FEHLER"),
        CmdOutput::ok(""),
        real_winhttp_direct(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("netsh.exe winhttp reset proxy")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn winhttp_repair_skips_backup_when_disabled() {
    let backups = TempDir::new("net_winhttp_no_backup");
    let mock = winhttp_repair(
        winhttp_with_proxy("proxy.corp:8080", ""),
        CmdOutput::with_output(1, "", "must not run"),
        CmdOutput::ok(""),
        real_winhttp_direct(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap();
    assert!(msg.contains("connects directly"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe export")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn a_proxy_that_comes_back_is_a_failure() {
    let backups = TempDir::new("net_winhttp_stays");
    let proxy = winhttp_with_proxy("proxy.corp:8080", "");
    let mock = winhttp_repair(proxy.clone(), CmdOutput::ok(""), CmdOutput::ok(""), proxy);
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_winhttp_proxy_dead", None)
        .await
        .unwrap_err();
    assert!(err.contains("still points at proxy.corp:8080"), "{err}");
}

#[tokio::test]
async fn a_refused_reset_says_what_netsh_said() {
    let backups = TempDir::new("net_winhttp_refused");
    let proxy = winhttp_with_proxy("proxy.corp:8080", "");
    let refused =
        CmdOutput::with_output(1, "Error writing proxy settings. (5) Access is denied.", "");
    let mock = winhttp_repair(proxy.clone(), CmdOutput::ok(""), refused, proxy);
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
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
    assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
}

#[tokio::test]
async fn the_winsock_repair_backs_up_catalog_and_leaves_ip_settings_alone() {
    let backups = TempDir::new("net_winsock_ok");
    let mock = MockCommandRunner::new();
    mock.add_written_file("reg.exe export", 2, "(exported winsock catalog)");
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response("netsh.exe", CmdOutput::ok(""));
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_winsock_corrupt", None)
        .await
        .unwrap();
    assert!(msg.contains("restart"), "{msg}");
    let executed = mock.executed();
    let export_pos = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export") && c.contains(WINSOCK_CATALOG))
        .expect("WINSOCK_CATALOG must be backed up before netsh winsock reset");
    let reset_pos = executed
        .iter()
        .position(|c| c == "netsh.exe winsock reset")
        .expect("netsh winsock reset must run");
    assert!(export_pos < reset_pos, "{executed:?}");
    assert!(!executed.iter().any(|c| c.contains("int ip reset")));
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn winsock_backup_failure_aborts_and_disabled_backup_skips_export() {
    let backups = TempDir::new("net_winsock_backup_fail");
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe export", CmdOutput::with_output(1, "", "FEHLER"));
    mock.add_response("netsh.exe", CmdOutput::ok(""));
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_winsock_corrupt", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("netsh.exe")));

    // When auto_backup_registry is false, reg export is skipped.
    let mock_no_backup = MockCommandRunner::new();
    mock_no_backup.add_response(
        "reg.exe export",
        CmdOutput::with_output(1, "", "must not run"),
    );
    mock_no_backup.add_response("netsh.exe", CmdOutput::ok(""));
    let msg = NetworkModule::with_runner(Arc::new(mock_no_backup.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix("net_winsock_corrupt", None)
        .await
        .unwrap();
    assert!(msg.contains("restart"), "{msg}");
    assert_eq!(mock_no_backup.executed(), ["netsh.exe winsock reset"]);
}

#[test]
fn provider_is_missing_uses_is_gone_for_existing_missing_and_unreadable_paths() {
    let dir = TempDir::new("winsock_is_gone");
    let present = dir.write_file("present_lsp.dll", b"dll");
    let absent = dir.path().join("absent_lsp.dll");
    // A path containing an embedded NUL or invalid Win32 syntax causes
    // `try_exists()` to return `Err`, which `is_gone` must treat as NOT gone
    // (fail safe, unlike `Path::exists()` which collapses every error to false).
    let unreadable = format!(r"{}\bad<>name?.dll", dir.path().display());

    assert!(!provider_is_missing(&WinsockProvider {
        path: present.to_string_lossy().into_owned(),
        for_32_bit: false,
    }));
    assert!(provider_is_missing(&WinsockProvider {
        path: absent.to_string_lossy().into_owned(),
        for_32_bit: false,
    }));
    assert!(!provider_is_missing(&WinsockProvider {
        path: unreadable,
        for_32_bit: false,
    }));
}

#[tokio::test]
async fn a_refused_winsock_reset_is_a_failure() {
    let backups = TempDir::new("net_winsock_refused");
    let mock = MockCommandRunner::new();
    mock.add_written_file("reg.exe export", 2, "(exported winsock catalog)");
    mock.add_response("reg.exe export", CmdOutput::ok(""));
    mock.add_response("netsh.exe", CmdOutput::with_output(1, "", "denied"));
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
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
    let issues = scan_user_proxy(internet_settings_with_proxy("proxy.school:3128"), Ok(())).await;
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
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe export")),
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
    let issues = NetworkModule::with_runner(Arc::new(adapter_off_mock(switched_off_adapters())))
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
    let issue = issues.iter().find(|i| i.id == wlan_disabled_id()).unwrap();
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

/// Real Windows 11 `Resolve-DnsName` failure when probing a dead IPv4 loopback
/// (`127.0.0.1` / `127.0.0.53`) or LAN host with closed UDP port 53 (`WSAECONNRESET`).
fn server_conn_reset() -> CmdOutput {
    CmdOutput::with_output(
        1,
        "FAILED|10054,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : Eine vorhandene Verbindung wurde vom Remotehost geschlossen\r\n",
        "",
    )
}

#[test]
fn only_a_timeout_means_a_server_is_dead() {
    assert!(server_timed_out(&server_timeout()));
    assert!(server_timed_out(&server_conn_reset()));
    assert!(server_timed_out(&CmdOutput::with_output(
        1,
        "FAILED|10061,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : Connection refused\r\n",
        "",
    )));
    assert!(server_timed_out(&CmdOutput::with_output(
        1,
        "FAILED|10065,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : No route to host\r\n",
        "",
    )));
    assert!(!server_timed_out(&server_answers()));
    // The server answered that the name does not exist or refused the query.
    assert!(!server_timed_out(&not_resolved()));
    assert!(!server_timed_out(&CmdOutput::with_output(
        1,
        "FAILED|DNS_ERROR_RCODE_REFUSED,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : DNS server refused\r\n",
        "",
    )));
    assert!(!server_timed_out(&CmdOutput::with_output(
        1,
        "FAILED|DNS_ERROR_RCODE_SERVER_FAILURE,Microsoft.DnsClient.Commands.ResolveDnsName|dns.google : Server failure\r\n",
        "",
    )));
    assert!(!server_timed_out(&CmdOutput::failed(1, "")));
}

#[tokio::test]
async fn dead_loopback_static_dns_returning_wsaeconnreset_10054_is_detected() {
    let mock = static_dns_mock(
        tcpip_with_static_dns("127.0.0.1"),
        server_conn_reset(),
        ping_answers(),
    );
    let issues = NetworkModule::with_runner(Arc::new(mock))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == ethernet_dead_dns_id())
        .expect("dead loopback static DNS returning 10054 must be detected");
    assert!(issue.is_selected);
    assert!(
        issue.technical_details.contains("NameServer: 127.0.0.1"),
        "{}",
        issue.technical_details
    );
    assert!(
        issue.technical_details.contains("10054:"),
        "{}",
        issue.technical_details
    );
    assert!(
        !issues.iter().any(|i| i.id == "net_dns_failure"),
        "dead static DNS must suppress generic flushdns fallback: {issues:?}"
    );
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
fn add_healthy_network_extras(mock: &MockCommandRunner) {
    mock.add_response("Get-NetTCPSetting", CmdOutput::ok("3|Normal\r\n"));
    mock.add_response(
        "Get-NetRoute",
        CmdOutput::ok(r#"{"adapters":[],"interfaces":[],"routes":[]}"#),
    );
    mock.add_response("wevtutil.exe", CmdOutput::ok(""));
}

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

    // Names do not resolve, and the DNS servers set on the adapters
    // cannot be read.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response(r"Tcpip\Parameters\Interfaces", refused());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    add_healthy_network_extras(&mock);
    assert_eq!(notes_after(mock).await, [DNS_SERVERS_NOT_CHECKED]);

    // A catalog that does not come back in time.
    let mock = MockCommandRunner::new();
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    add_healthy_network_extras(&mock);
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
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(PROBE, resolved());
    mock.add_response("ping.exe", ping_answers());
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    add_healthy_network_extras(&mock);
    let notes = notes_after(mock).await;
    assert!(notes.is_empty(), "{notes:?}");

    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(
        "reg.exe",
        CmdOutput::ok(internet_settings_with_proxy("proxy.school:3128")),
    );
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    add_healthy_network_extras(&mock);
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

    let (issues, steps) = scan_with_steps(offline(winhttp_with_proxy("proxy.corp:8080", ""))).await;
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
    let wlan = issues.iter().find(|i| i.id == wlan_disabled_id()).unwrap();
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
    let wlan = issues.iter().find(|i| i.id == wlan_disabled_id()).unwrap();
    assert!(!wlan.is_selected);

    // Nothing answers: the switched-off adapter is the only one that
    // could connect, and switching it on is ticked.
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(physical));
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", CmdOutput::failed(1, ""));
    let (issues, _) = scan_with_steps(mock).await;
    let wlan = issues.iter().find(|i| i.id == wlan_disabled_id()).unwrap();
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

// ---------------------------------------------------------------------------
// NRPT (VPN killswitch leftovers under DnsPolicyConfig)
// ---------------------------------------------------------------------------

const NRPT_RULE_GUID: &str = "{A1B2C3D4-1111-2222-3333-444444444444}";
const NRPT_CORP_GUID: &str = "{B2C3D4E5-1111-2222-3333-444444444444}";
const NRPT_DA_GUID: &str = "{C3D4E5F6-1111-2222-3333-444444444444}";
const NRPT_QUERY: &str = "DnsPolicyConfig";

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

fn nrpt_issue_id_for(subkey: &str) -> String {
    format!("net_nrpt_dead_{}", guid_slug(subkey))
}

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
        by_name(NRPT_RULE_GUID).catch_all_generic_dns(),
        Some(NrptServersKind::Blackhole)
    );
    assert_eq!(
        by_name(NRPT_RULE_GUID).comment.as_deref(),
        Some("Killswitch")
    );
    assert_eq!(
        nrpt_issue_id(by_name(NRPT_RULE_GUID)),
        nrpt_issue_id_for(NRPT_RULE_GUID)
    );
    assert_eq!(by_name(NRPT_CORP_GUID).catch_all_generic_dns(), None);
    assert_eq!(by_name(NRPT_DA_GUID).catch_all_generic_dns(), None);
    assert_eq!(
        by_name("EmptyCatchAll").catch_all_generic_dns(),
        Some(NrptServersKind::Blackhole)
    );
    assert_eq!(
        by_name("LoopbackCatchAll").catch_all_generic_dns(),
        Some(NrptServersKind::Loopback(vec![
            "127.0.0.1".to_string(),
            "::1".to_string()
        ]))
    );
    assert_eq!(
        by_name("RemoteCatchAll").catch_all_generic_dns(),
        Some(NrptServersKind::Remote(vec![
            "10.64.0.1".to_string(),
            "10.64.0.2".to_string()
        ]))
    );
    assert_eq!(by_name("DnssecOnly").catch_all_generic_dns(), None);
    assert_eq!(by_name("DisabledRule").catch_all_generic_dns(), None);
    assert_eq!(
        by_name("MalformedCatchAll").catch_all_generic_dns(),
        Some(NrptServersKind::Blackhole)
    );
    assert_eq!(
        by_name("Ipv6Blackhole").catch_all_generic_dns(),
        Some(NrptServersKind::Blackhole)
    );
}

fn nrpt_scan_mock(
    nrpt: CmdOutput,
    resolver: CmdOutput,
    ping: CmdOutput,
    server_probe: Option<CmdOutput>,
) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(NRPT_QUERY, nrpt);
    mock.add_response(
        r"Tcpip\Parameters\Interfaces",
        CmdOutput::ok(real_tcpip_interfaces()),
    );
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    if let Some(probe) = server_probe {
        mock.add_response(SERVER_PROBE, probe);
    }
    mock.add_response(PROBE, resolver);
    mock.add_response("ping.exe", ping);
    mock
}

#[tokio::test]
async fn nrpt_blackhole_while_ip_reachable_is_selected_and_suppresses_dns_failure() {
    for raw_servers in [Some(""), Some("0.0.0.0"), None] {
        let nrpt = nrpt_query_output(&[nrpt_subkey_block(
            NRPT_RULE_GUID,
            r".\0",
            0x8,
            raw_servers,
            Some("VPN Killswitch"),
        )]);
        let mock = nrpt_scan_mock(CmdOutput::ok(nrpt), not_resolved(), ping_answers(), None);
        let issues = NetworkModule::with_runner(Arc::new(mock))
            .scan(None)
            .await
            .unwrap();
        let issue = issues
            .iter()
            .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
            .expect("blackhole catch-all NRPT rule must be reported");
        assert_eq!(issue.severity, Severity::Critical);
        assert_eq!(issue.risk_score, RiskScore::Medium);
        assert!(
            issue.is_selected,
            "active DNS blockade while IP works should be selected"
        );
        assert!(!issue.requires_reboot);
        assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
        assert!(issue.technical_details.contains(NRPT_RULE_GUID));
        assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
        assert!(
            !issues.iter().any(|i| i.id == "net_dns_failure"),
            "generic flushdns finding should be suppressed when NRPT explains the outage: {issues:?}"
        );
    }
}

#[tokio::test]
async fn nrpt_blackhole_while_offline_or_dns_healthy_starts_unselected() {
    let nrpt = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        Some("Mullvad Lockdown"),
    )]);

    // Offline (ping fails too): could be an intentional full-lockdown VPN killswitch.
    let offline = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        not_resolved(),
        CmdOutput::failed(1, ""),
        None,
    );
    let issues = NetworkModule::with_runner(Arc::new(offline))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("blackhole rule reported");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(!issue.is_selected, "must start unselected while offline");

    // DNS currently works: stale/dormant blackhole must also start unselected.
    let healthy_dns = nrpt_scan_mock(CmdOutput::ok(nrpt), resolved(), ping_answers(), None);
    let issues = NetworkModule::with_runner(Arc::new(healthy_dns))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("dormant blackhole rule reported");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(!issue.is_selected);
}

#[tokio::test]
async fn nrpt_loopback_rule_distinguishes_working_vs_dead_and_offline() {
    let nrpt = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("127.0.0.1"),
        Some("Local Stub"),
    )]);

    // Working local DNS stub (resolver succeeds): never flagged and never probed.
    let working = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        resolved(),
        ping_answers(),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(working.clone()))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));
    assert!(
        !working.executed().iter().any(|c| c.contains(SERVER_PROBE)),
        "healthy resolver must not probe NRPT servers"
    );

    // Dead loopback + IP reachable -> selected Critical, suppresses net_dns_failure.
    let dead_online = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        not_resolved(),
        ping_answers(),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(dead_online))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("dead loopback NRPT rule");
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.is_selected);
    assert!(!issues.iter().any(|i| i.id == "net_dns_failure"));

    // Dead loopback + offline -> unselected Warning.
    let dead_offline = nrpt_scan_mock(
        CmdOutput::ok(nrpt),
        not_resolved(),
        CmdOutput::failed(1, ""),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(dead_offline))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("dead loopback NRPT rule while offline");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(!issue.is_selected);
}

#[tokio::test]
async fn nrpt_loopback_rule_detects_dead_stub_returning_wsaeconnreset_10054() {
    let nrpt = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("127.0.0.53"),
        Some("Uninstalled Local Stub"),
    )]);

    // Online + dead IPv4 loopback returning WSAECONNRESET (10054) -> Critical,
    // selected, and suppresses generic net_dns_failure.
    let dead_online = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        not_resolved(),
        ping_answers(),
        Some(server_conn_reset()),
    );
    let issues = NetworkModule::with_runner(Arc::new(dead_online))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("dead loopback NRPT rule returning 10054 must be detected");
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.is_selected);
    assert!(
        issue.technical_details.contains("127.0.0.53: 10054:"),
        "{}",
        issue.technical_details
    );
    assert!(
        !issues.iter().any(|i| i.id == "net_dns_failure"),
        "dead loopback NRPT rule must suppress generic flushdns fallback: {issues:?}"
    );

    // Offline + dead IPv4 loopback returning 10054 -> unselected Warning.
    let dead_offline = nrpt_scan_mock(
        CmdOutput::ok(nrpt),
        not_resolved(),
        CmdOutput::failed(1, ""),
        Some(server_conn_reset()),
    );
    let issues = NetworkModule::with_runner(Arc::new(dead_offline))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("dead loopback NRPT rule while offline");
    assert_eq!(issue.severity, Severity::Warning);
    assert!(!issue.is_selected);
}

#[tokio::test]
async fn nrpt_remote_vpn_rule_only_flagged_when_ip_reachable_and_servers_timeout() {
    let nrpt = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("10.64.0.1"),
        Some("WireGuard"),
    )]);

    // Active VPN (DNS resolves): never flagged.
    let active = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        resolved(),
        ping_answers(),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(active))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));

    // Router off (ping fails): remote VPN DNS cannot be judged.
    let offline = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        not_resolved(),
        CmdOutput::failed(1, ""),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(offline))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));

    // Server answers (even if general DNS probe failed): never flagged.
    let answers = nrpt_scan_mock(
        CmdOutput::ok(nrpt.clone()),
        not_resolved(),
        ping_answers(),
        Some(server_answers()),
    );
    let issues = NetworkModule::with_runner(Arc::new(answers))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));

    // Orphaned VPN tunnel IP: DNS dead, IP reachable, 10.64.0.1 times out -> flagged & selected.
    let orphaned = nrpt_scan_mock(
        CmdOutput::ok(nrpt),
        not_resolved(),
        ping_answers(),
        Some(server_timeout()),
    );
    let issues = NetworkModule::with_runner(Arc::new(orphaned))
        .scan(None)
        .await
        .unwrap();
    let issue = issues
        .iter()
        .find(|i| i.id == nrpt_issue_id_for(NRPT_RULE_GUID))
        .expect("orphaned VPN NRPT rule");
    assert_eq!(issue.severity, Severity::Critical);
    assert!(issue.is_selected);
    assert!(issue.technical_details.contains("10.64.0.1"));
    assert!(!issues.iter().any(|i| i.id == "net_dns_failure"));
}

#[tokio::test]
async fn nrpt_corporate_split_dns_directaccess_and_missing_key_are_not_findings() {
    let legit = nrpt_query_output(&[
        nrpt_subkey_block(
            NRPT_CORP_GUID,
            r".corp.local\0",
            0x8,
            Some("10.50.0.10"),
            None,
        ),
        nrpt_subkey_block(NRPT_DA_GUID, r".\0", 0xa, Some(""), Some("DirectAccess")),
        nrpt_subkey_block("DnssecRule", r".\0", 0x1, None, None),
    ]);
    let mock = nrpt_scan_mock(
        CmdOutput::ok(legit),
        not_resolved(),
        ping_answers(),
        Some(server_timeout()),
    );
    let module = NetworkModule::with_runner(Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));
    assert!(!module.not_checked().iter().any(|n| n == NRPT_NOT_CHECKED));

    // Missing DnsPolicyConfig key is healthy, not an error.
    let missing = nrpt_scan_mock(
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
        resolved(),
        ping_answers(),
        None,
    );
    let module = NetworkModule::with_runner(Arc::new(missing));
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));
    assert!(!module.not_checked().iter().any(|n| n == NRPT_NOT_CHECKED));
}

#[tokio::test]
async fn nrpt_query_failure_reports_not_checked() {
    let mock = nrpt_scan_mock(
        CmdOutput::failed(5, "Access is denied."),
        resolved(),
        ping_answers(),
        None,
    );
    let module = NetworkModule::with_runner(Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    assert!(!issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_")));
    assert!(module.not_checked().iter().any(|n| n == NRPT_NOT_CHECKED));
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
async fn nrpt_repair_backs_up_deletes_flushes_and_reads_back() {
    let backups = TempDir::new("net_nrpt_ok");
    let before = nrpt_query_output(&[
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
    ]);
    let after = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_CORP_GUID,
        r".corp.local\0",
        0x8,
        Some("10.50.0.10"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        before,
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        after,
        not_resolved(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap();
    assert!(msg.contains(NRPT_RULE_GUID), "{msg}");
    let executed = mock.executed();
    let export_pos = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export") && c.contains(NRPT_RULE_GUID))
        .expect("registry backup of exact NRPT subkey must run before delete");
    let delete_pos = executed
        .iter()
        .position(|c| c == &format!(r"reg.exe delete {NRPT_KEY}\{NRPT_RULE_GUID} /f"))
        .expect("exact NRPT subkey must be deleted");
    let flush_pos = executed
        .iter()
        .position(|c| c == "ipconfig.exe /flushdns")
        .expect("DNS cache should be flushed after removing NRPT rule");
    assert!(
        export_pos < delete_pos && delete_pos < flush_pos,
        "{executed:?}"
    );
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn nrpt_repair_backup_failure_aborts_without_deleting() {
    let backups = TempDir::new("net_nrpt_backup_fail");
    let before = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        before,
        CmdOutput::with_output(1, "", "FEHLER"),
        CmdOutput::ok(""),
        nrpt_query_output(&[]),
        not_resolved(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe delete")));
}

#[tokio::test]
async fn nrpt_repair_skips_backup_when_disabled() {
    let backups = TempDir::new("net_nrpt_no_backup");
    let before = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        before,
        CmdOutput::with_output(1, "", "must not run"),
        CmdOutput::ok(""),
        nrpt_query_output(&[]),
        not_resolved(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap();
    assert!(msg.contains("Removed"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe export"))
    );
}

#[tokio::test]
async fn nrpt_repair_readback_failure_reports_error() {
    let backups = TempDir::new("net_nrpt_stays");
    let rule = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        rule.clone(),
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        rule,
        not_resolved(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap_err();
    assert!(err.contains("still present"), "{err}");
}

#[tokio::test]
async fn nrpt_repair_refused_delete_reports_error() {
    let backups = TempDir::new("net_nrpt_refused");
    let rule = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("0.0.0.0"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        rule,
        CmdOutput::ok(""),
        CmdOutput::with_output(1, "", "Access is denied."),
        nrpt_query_output(&[]),
        not_resolved(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be removed"), "{err}");
}

#[tokio::test]
async fn nrpt_repair_leaves_working_remote_rule_alone_when_names_resolve() {
    let backups = TempDir::new("net_nrpt_resolves");
    let rule = nrpt_query_output(&[nrpt_subkey_block(
        NRPT_RULE_GUID,
        r".\0",
        0x8,
        Some("10.64.0.1"),
        None,
    )]);
    let mock = nrpt_repair_mock(
        rule,
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        nrpt_query_output(&[]),
        resolved(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix(&nrpt_issue_id_for(NRPT_RULE_GUID), None)
        .await
        .unwrap();
    assert!(msg.contains("nothing was changed"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("reg.exe export") || c.contains("reg.exe delete")),
        "{:?}",
        mock.executed()
    );
}

// ---------------------------------------------------------------------------
// AutoConfigURL (PAC proxy)
// ---------------------------------------------------------------------------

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

#[test]
fn pac_url_endpoints_and_loopback_detection() {
    assert_eq!(
        pac_url_endpoint("http://127.0.0.1:8888/proxy.pac").as_deref(),
        Some("127.0.0.1:8888")
    );
    assert_eq!(
        pac_url_endpoint("http://localhost/wpad.dat").as_deref(),
        Some("localhost:80")
    );
    assert_eq!(
        pac_url_endpoint("https://pac.corp.example/proxy.pac").as_deref(),
        Some("pac.corp.example:443")
    );
    assert_eq!(
        pac_url_endpoint("HTTPS://pac.corp.example:8443/proxy.pac?v=1").as_deref(),
        Some("pac.corp.example:8443")
    );
    assert_eq!(
        pac_url_endpoint("http://[::1]:8080/pac").as_deref(),
        Some("[::1]:8080")
    );
    assert_eq!(
        pac_url_endpoint("https://[::1]/pac").as_deref(),
        Some("[::1]:443")
    );
    assert_eq!(
        pac_url_endpoint("http://user:pass@proxy.corp:3128/pac").as_deref(),
        Some("proxy.corp:3128")
    );
    assert_eq!(pac_url_endpoint("file:///C:/proxy.pac"), None);
    assert_eq!(pac_url_endpoint(""), None);

    assert!(pac_url_is_on_this_pc("http://127.0.0.1:8888/proxy.pac"));
    assert!(pac_url_is_on_this_pc("http://localhost/wpad.dat"));
    assert!(pac_url_is_on_this_pc("https://[::1]/proxy.pac"));
    assert!(!pac_url_is_on_this_pc("https://pac.corp.example/proxy.pac"));
    assert!(!pac_url_is_on_this_pc("file:///C:/proxy.pac"));
}

#[tokio::test]
async fn pac_proxy_that_answers_is_left_alone() {
    for url in [
        "https://pac.corp.example/proxy.pac",
        "http://127.0.0.1:8888/proxy.pac",
    ] {
        let issues = scan_user_proxy(internet_settings_with_pac(url), Ok(())).await;
        assert!(
            !issues.iter().any(|i| i.id == "net_autoconfig_url"),
            "{url}: {issues:?}"
        );
        assert!(!issues.iter().any(|i| i.id == "net_proxy_active"));
    }
}

#[tokio::test]
async fn pac_proxy_that_does_not_answer_is_a_finding() {
    let url = "http://127.0.0.1:8888/proxy.pac";
    let issues = scan_user_proxy(
        internet_settings_with_pac(url),
        Err("connection refused".to_string()),
    )
    .await;
    let issue = issues
        .iter()
        .find(|i| i.id == "net_autoconfig_url")
        .expect("unreachable AutoConfigURL must be flagged");
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.is_selected);
    assert!(!issue.requires_reboot);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(issue.title.contains(url));
    assert!(
        issue
            .technical_details
            .contains("127.0.0.1:8888: connection refused")
    );
    assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
    assert!(!issues.iter().any(|i| i.id == "net_proxy_active"));
}

#[tokio::test]
async fn pac_proxy_offline_skips_remote_but_judges_localhost() {
    let offline_pac = |url: &str| {
        let mock = MockCommandRunner::new();
        mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
        mock.add_response("reg.exe", CmdOutput::ok(internet_settings_with_pac(url)));
        mock.add_response(PROBE, not_resolved());
        mock.add_response("ping.exe", CmdOutput::failed(1, ""));
        mock
    };

    let (issues, steps) = scan_with_steps(offline_pac("https://pac.corp.example/proxy.pac")).await;
    assert!(!issues.iter().any(|i| i.id == "net_autoconfig_url"));
    assert!(
        steps.iter().any(|s| s == "PAC proxy not judged"),
        "{steps:?}"
    );

    let (issues, _) = scan_with_steps(offline_pac("http://127.0.0.1:8888/proxy.pac")).await;
    assert!(issues.iter().any(|i| i.id == "net_autoconfig_url"));
}

#[tokio::test]
async fn pac_file_url_is_not_flagged_or_probed() {
    let issues = scan_user_proxy(
        internet_settings_with_pac("file:///C:/proxy.pac"),
        Err("should not probe".to_string()),
    )
    .await;
    assert!(!issues.iter().any(|i| i.id == "net_autoconfig_url"));
}

#[tokio::test]
async fn pac_and_manual_proxy_coexist_cleanly() {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(
        "reg.exe",
        CmdOutput::ok(internet_settings_with_proxy_and_pac(
            "127.0.0.1:8888",
            "http://127.0.0.1:9999/proxy.pac",
        )),
    );
    mock.add_response(PROBE, resolved());

    // Manual proxy alive (8888), PAC dead (9999) -> only net_autoconfig_url.
    let issues = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_proxy_probe(Arc::new(|endpoint: &str| {
            if endpoint == "127.0.0.1:8888" {
                Ok(())
            } else {
                Err("connection refused".to_string())
            }
        }))
        .scan(None)
        .await
        .unwrap();
    assert!(!issues.iter().any(|i| i.id == "net_proxy_active"));
    assert!(issues.iter().any(|i| i.id == "net_autoconfig_url"));

    // Both dead -> both findings raised, and Internet Settings queried only once per scan.
    let mock2 = MockCommandRunner::new();
    mock2.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock2.add_response(
        "reg.exe",
        CmdOutput::ok(internet_settings_with_proxy_and_pac(
            "127.0.0.1:8888",
            "http://127.0.0.1:9999/proxy.pac",
        )),
    );
    mock2.add_response(PROBE, resolved());
    let issues = NetworkModule::with_runner(Arc::new(mock2.clone()))
        .with_proxy_probe(Arc::new(|_: &str| Err("connection refused".to_string())))
        .scan(None)
        .await
        .unwrap();
    assert!(issues.iter().any(|i| i.id == "net_proxy_active"));
    assert!(issues.iter().any(|i| i.id == "net_autoconfig_url"));
    let inet_queries = mock2
        .executed()
        .iter()
        .filter(|c| c.contains(INTERNET_SETTINGS_KEY))
        .count();
    assert_eq!(inet_queries, 1, "{:?}", mock2.executed());
}

fn pac_repair_mock(export: CmdOutput, delete: CmdOutput, after: String) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "reg.exe query",
        CmdOutput::ok(internet_settings_with_pac(
            "http://127.0.0.1:8888/proxy.pac",
        )),
    );
    if export.success {
        mock.add_written_file("reg.exe export", 2, "(what reg export wrote)");
    }
    mock.add_response("reg.exe export", export);
    mock.add_response("reg.exe delete", delete);
    mock.add_response_after("reg.exe delete", "reg.exe query", CmdOutput::ok(after));
    mock
}

#[tokio::test]
async fn pac_repair_backs_up_deletes_and_reads_back() {
    let backups = TempDir::new("net_pac_ok");
    let mock = pac_repair_mock(
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_autoconfig_url", None)
        .await
        .unwrap();
    assert!(msg.contains("http://127.0.0.1:8888/proxy.pac"), "{msg}");
    let executed = mock.executed();
    let export_pos = executed
        .iter()
        .position(|c| c.starts_with("reg.exe export"))
        .expect("registry backup must run before deleting AutoConfigURL");
    let delete_pos = executed
        .iter()
        .position(|c| {
            c == r"reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings /v AutoConfigURL /f"
        })
        .expect("AutoConfigURL value must be deleted");
    assert!(export_pos < delete_pos, "{executed:?}");
    assert_eq!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .len(),
        1
    );
}

#[tokio::test]
async fn pac_repair_backup_failure_aborts_without_modifying_registry() {
    let backups = TempDir::new("net_pac_backup_fail");
    let mock = pac_repair_mock(
        CmdOutput::with_output(1, "", "FEHLER"),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_autoconfig_url", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe delete")));
}

#[tokio::test]
async fn pac_repair_skips_backup_when_disabled() {
    let backups = TempDir::new("net_pac_no_backup");
    let mock = pac_repair_mock(
        CmdOutput::with_output(1, "", "must not run"),
        CmdOutput::ok(""),
        real_internet_settings(),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix("net_autoconfig_url", None)
        .await
        .unwrap();
    assert!(msg.contains("removed"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.starts_with("reg.exe export"))
    );
}

#[tokio::test]
async fn pac_repair_readback_failure_and_refused_delete() {
    let backups = TempDir::new("net_pac_stays");
    let mock = pac_repair_mock(
        CmdOutput::ok(""),
        CmdOutput::ok(""),
        internet_settings_with_pac("http://127.0.0.1:8888/proxy.pac"),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_autoconfig_url", None)
        .await
        .unwrap_err();
    assert!(err.contains("still set"), "{err}");

    let backups = TempDir::new("net_pac_refused");
    let mock = pac_repair_mock(
        CmdOutput::ok(""),
        CmdOutput::with_output(1, "", "Access is denied."),
        real_internet_settings(),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_autoconfig_url", None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be removed"), "{err}");
}

// ---------------------------------------------------------------------------
// NCSI EnableActiveProbing = 0
// ---------------------------------------------------------------------------

fn ncsi_reg_output(value: u32) -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet\r\n    {NCSI_ACTIVE_PROBING_VALUE}    REG_DWORD    0x{value:x}\r\n"
    )
}

async fn scan_ncsi(ncsi_response: CmdOutput) -> (Vec<Issue>, Vec<String>) {
    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(real_adapters()));
    mock.add_response(NCSI_ACTIVE_PROBING_VALUE, ncsi_response);
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    mock.add_response(PROBE, resolved());
    add_healthy_network_extras(&mock);
    let module = NetworkModule::with_runner(Arc::new(mock));
    let issues = module.scan(None).await.unwrap();
    (issues, module.not_checked())
}

#[tokio::test]
async fn ncsi_probing_zero_is_a_finding() {
    let (issues, notes) = scan_ncsi(CmdOutput::ok(ncsi_reg_output(0))).await;
    assert!(notes.is_empty(), "{notes:?}");
    let issue = issues
        .iter()
        .find(|i| i.id == "net_ncsi_probing_disabled")
        .expect("EnableActiveProbing = 0 must be reported");
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert!(issue.is_selected);
    assert!(!issue.requires_reboot);
    assert_eq!(issue.benefit, Some(RepairBenefit::Internet));
    assert!(issue.description.contains("OneDrive"));
    assert!(issue.technical_details.contains(NCSI_INTERNET_KEY));
    assert!(issue.fix_steps.iter().any(|s| s.contains("Back up")));
}

#[tokio::test]
async fn ncsi_probing_one_or_missing_is_not_a_finding() {
    let (issues, notes) = scan_ncsi(CmdOutput::ok(ncsi_reg_output(1))).await;
    assert!(!issues.iter().any(|i| i.id == "net_ncsi_probing_disabled"));
    assert!(notes.is_empty(), "{notes:?}");

    let (issues, notes) = scan_ncsi(CmdOutput::with_output(
        1,
        "",
        "ERROR: The system was unable to find the specified registry key or value.",
    ))
    .await;
    assert!(!issues.iter().any(|i| i.id == "net_ncsi_probing_disabled"));
    assert!(notes.is_empty(), "{notes:?}");
}

#[tokio::test]
async fn ncsi_query_failure_reports_not_checked() {
    let (issues, notes) = scan_ncsi(CmdOutput::failed(5, "Access is denied.")).await;
    assert!(!issues.iter().any(|i| i.id == "net_ncsi_probing_disabled"));
    assert!(notes.iter().any(|n| n == NCSI_NOT_CHECKED), "{notes:?}");
}

fn ncsi_repair_mock(before: CmdOutput, add: CmdOutput, after: CmdOutput) -> MockCommandRunner {
    let mock = MockCommandRunner::new();
    mock.add_response("reg.exe query", before);
    mock.add_response("reg.exe add", add);
    mock.add_response_after("reg.exe add", "reg.exe query", after);
    mock
}

#[tokio::test]
async fn ncsi_repair_backs_up_sets_one_and_reads_back() {
    let backups = TempDir::new("net_ncsi_ok");
    let mock = ncsi_repair_mock(
        CmdOutput::ok(ncsi_reg_output(0)),
        CmdOutput::ok(""),
        CmdOutput::ok(ncsi_reg_output(1)),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap();
    assert!(msg.contains("EnableActiveProbing = 1"), "{msg}");
    let executed = mock.executed();
    assert!(executed.contains(&format!(
        "reg.exe add {NCSI_INTERNET_KEY} /v {NCSI_ACTIVE_PROBING_VALUE} /t REG_DWORD /d 1 /f"
    )));
    let records = RegBackupManager::with_dir(backups.path().to_path_buf()).list_backups();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].key_path, NCSI_INTERNET_KEY);
}

#[tokio::test]
async fn ncsi_repair_backup_failure_aborts_without_modifying_registry() {
    let dir = TempDir::new("net_ncsi_backup_fail");
    // Point backup_dir at a regular file so backup folder creation fails.
    let blocking_file = dir.path().join("not_a_dir");
    std::fs::write(&blocking_file, b"x").unwrap();

    let mock = ncsi_repair_mock(
        CmdOutput::ok(ncsi_reg_output(0)),
        CmdOutput::ok(""),
        CmdOutput::ok(ncsi_reg_output(1)),
    );
    let err = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(blocking_file)
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap_err();
    assert!(err.starts_with("Aborted"), "{err}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));
}

#[tokio::test]
async fn ncsi_repair_skips_backup_when_disabled() {
    let backups = TempDir::new("net_ncsi_no_backup");
    let mock = ncsi_repair_mock(
        CmdOutput::ok(ncsi_reg_output(0)),
        CmdOutput::ok(""),
        CmdOutput::ok(ncsi_reg_output(1)),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .backing_up_registry(false)
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap();
    assert!(msg.contains("EnableActiveProbing = 1"), "{msg}");
    assert!(
        RegBackupManager::with_dir(backups.path().to_path_buf())
            .list_backups()
            .is_empty()
    );
}

#[tokio::test]
async fn ncsi_repair_readback_failure_refused_write_and_already_enabled() {
    // Reverted to 0 after write -> failure.
    let backups = TempDir::new("net_ncsi_stays");
    let mock = ncsi_repair_mock(
        CmdOutput::ok(ncsi_reg_output(0)),
        CmdOutput::ok(""),
        CmdOutput::ok(ncsi_reg_output(0)),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("did not stay set to 1"), "{err}");

    // Refused reg add -> failure.
    let backups = TempDir::new("net_ncsi_refused");
    let mock = ncsi_repair_mock(
        CmdOutput::ok(ncsi_reg_output(0)),
        CmdOutput::with_output(1, "", "Access is denied."),
        CmdOutput::ok(ncsi_reg_output(1)),
    );
    let err = NetworkModule::with_runner(Arc::new(mock))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap_err();
    assert!(err.contains("could not be set to 1"), "{err}");

    // Already enabled (missing value) -> no-op.
    let backups = TempDir::new("net_ncsi_noop");
    let mock = ncsi_repair_mock(
        CmdOutput::with_output(
            1,
            "",
            "ERROR: The system was unable to find the specified registry key or value.",
        ),
        CmdOutput::ok(""),
        CmdOutput::ok(ncsi_reg_output(1)),
    );
    let msg = NetworkModule::with_runner(Arc::new(mock.clone()))
        .with_backup_dir(backups.path().to_path_buf())
        .fix("net_ncsi_probing_disabled", None)
        .await
        .unwrap();
    assert!(msg.contains("already enabled"), "{msg}");
    assert!(!mock.executed().iter().any(|c| c.contains("reg.exe add")));
}

#[tokio::test]
async fn static_ip_adapter_dead_dns_is_advice_only_and_refuses_auto_reset() {
    // Physical adapter with DHCP disabled (`Disabled`) + dead static DNS.
    let static_adapters =
        "{11111111-2222-3333-4444-555555555555}|Up|Up|Disabled|192.168.1.50|Ethernet\n";
    let tcpip = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{11111111-2222-3333-4444-555555555555}\r\n    NameServer    REG_SZ    10.0.0.53\r\n\r\n";

    let mock = MockCommandRunner::new();
    mock.add_response(CATALOG, CmdOutput::ok(real_catalog()));
    mock.add_response(PHYSICAL, CmdOutput::ok(static_adapters));
    mock.add_response("reg.exe query HKLM\\SYSTEM", CmdOutput::ok(tcpip));
    mock.add_response("reg.exe", CmdOutput::ok(real_internet_settings()));
    mock.add_response(SERVER_PROBE, server_timeout());
    mock.add_response(PROBE, not_resolved());
    mock.add_response("ping.exe", ping_answers());

    let module = NetworkModule::with_runner(Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();
    let dns_issue = issues
        .iter()
        .find(|i| i.id.starts_with("net_static_dns_dead_"))
        .expect("static-IP dead DNS finding must be raised");
    assert!(
        dns_issue.advice_only,
        "static-IP adapter dead DNS must be advice_only"
    );
    assert!(
        !dns_issue.is_selected,
        "static-IP adapter dead DNS must NOT be auto-selected"
    );

    // Attempting to fix it directly must refuse without calling Set-DnsClientServerAddress.
    let err = module.fix(&dns_issue.id, None).await.unwrap_err();
    assert!(err.contains("DHCP is disabled"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("Set-DnsClientServerAddress")),
        "fix_dead_dns must not reset DNS on a static-IP adapter"
    );
}

#[test]
fn non_ascii_proxy_and_pac_urls_never_panic_on_utf8_boundaries() {
    assert_eq!(proxy_endpoints("прокси:8080"), vec!["прокси:8080"]);
    assert_eq!(
        proxy_endpoints("proxy-ü.local:8080"),
        vec!["proxy-ü.local:8080"]
    );
    assert_eq!(pac_url_endpoint("file://Ü/proxy.pac"), None);
    assert_eq!(pac_url_endpoint("прокси://host/pac"), None);
}
