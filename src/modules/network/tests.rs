use super::adapters::guid_slug;
use super::winsock::provider_is_missing_where;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner, timed_out};
use crate::utils::registry::InMemoryRegistryStore;
use crate::utils::test_tmp::TempDir;

const PROBE: &str = "Resolve-DnsName";
const CAT: &str = "Protocol_Catalog9";
const PHYS: &str = "$_.AdminStatus";
const ETH: &str = "{E9CE66A4-C563-4C8B-B099-1206C25056CE}";
const WLAN: &str = "{7D6A3B1C-0000-0000-0000-000000000001}";
const STATIC: &str = "{11111111-2222-3333-4444-555555555555}";
const NRPT_G: &str = "{A1B2C3D4-1111-2222-3333-444444444444}";
const PING_OK: &str = "Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57";
const R_AD: &str = r#"[{"guid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"],"name":"Ethernet"}]"#;

macro_rules! load_fx {
    ($name:literal) => {
        crate::utils::decode::decode_output(include_bytes!(concat!(
            "../../../tests/fixtures/console/",
            $name
        )))
    };
}

fn id_of(p: &str, k: &str) -> String {
    format!("{p}_{}", guid_slug(k))
}
fn find<'a>(issues: &'a [Issue], id: &str) -> &'a Issue {
    issues.iter().find(|i| i.id == id).unwrap()
}
fn bkp_n(d: &TempDir) -> usize {
    RegBackupManager::with_dir(d.path().to_path_buf())
        .list_backups()
        .len()
}
fn res_ok() -> CmdOutput {
    CmdOutput::ok(load_fx!("powershell_resolve_dns_google.bin"))
}
fn nxd() -> CmdOutput {
    CmdOutput::with_output(1, load_fx!("powershell_resolve_dns_nxdomain_de.bin"), "")
}
fn srv_to() -> CmdOutput {
    CmdOutput::with_output(
        1,
        load_fx!("powershell_resolve_dns_server_timeout_de.bin"),
        "",
    )
}
fn r_cat() -> String {
    load_fx!("reg_query_winsock_catalog.bin")
}
fn r_wh() -> String {
    load_fx!("reg_query_winhttp_direct.bin")
}
fn r_inet() -> String {
    load_fx!("reg_query_internet_settings.bin")
}
fn r_tcp() -> String {
    load_fx!("reg_query_tcpip_interfaces.bin")
}
fn cat_name(entry: &str, path: &str) -> String {
    const IT: &str = "    PackedCatalogItem    REG_BINARY    ";
    let (suf, mut inside) = (format!("\\{entry}"), false);
    r_cat()
        .lines()
        .map(|l| {
            if l.starts_with("HKEY_") {
                inside = l.ends_with(&suf);
            }
            match l.strip_prefix(IT) {
                Some(h) if inside => {
                    let mut b = path.as_bytes().to_vec();
                    b.resize(260, 0);
                    let e: String = b.iter().map(|x| format!("{x:02X}")).collect();
                    format!("{IT}{e}{}", &h[e.len()..])
                }
                _ => l.into(),
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}
fn wh_flags(fl: u32, s: &str, bp: &str) -> String {
    let mut b = vec![0x18, 0, 0, 0, 0, 0, 0, 0];
    b.extend(fl.to_le_bytes());
    for t in [s, bp] {
        b.extend((t.len() as u32).to_le_bytes());
        b.extend(t.as_bytes());
    }
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    r_wh().replace("1800000000000000010000000000000000000000", &hex)
}
fn i_px(s: &str) -> String {
    r_inet().replace(
        "    ProxyEnable    REG_DWORD    0x0\r\n",
        &format!("    ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    {s}\r\n"),
    )
}
fn i_pac(u: &str) -> String {
    r_inet().replace(
        "    ProxyEnable    REG_DWORD    0x0\r\n",
        &format!("    ProxyEnable    REG_DWORD    0x0\r\n    AutoConfigURL    REG_SZ    {u}\r\n"),
    )
}
fn tcp_dns(s: &str) -> String {
    let r = r_tcp();
    let (h, t) = r.split_at(
        r.find(r"Interfaces\{e9ce66a4-c563-4c8b-b099-1206c25056ce}")
            .unwrap(),
    );
    format!(
        "{h}{}",
        t.replacen(
            "    NameServer    REG_SZ    \r\n",
            &format!("    NameServer    REG_SZ    {s}\r\n"),
            1
        )
    )
}
fn nrpt_out(sub: &str, nm: &str, op: u32, dns: Option<&str>) -> String {
    let mut s = format!(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\r\n\
         \r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{sub}\r\n\
         \x20   Version    REG_DWORD    0x2\r\n    Name    REG_MULTI_SZ    {nm}\r\n    ConfigOptions    REG_DWORD    0x{op:x}"
    );
    if let Some(d) = dns {
        s.push_str(&format!("\r\n    GenericDNSServers    REG_SZ    {d}"));
    }
    s.push_str("\r\n");
    s
}

struct H {
    store: InMemoryRegistryStore,
    ad: CmdOutput,
    res: Option<CmdOutput>,
    ping: Option<CmdOutput>,
    srv: Option<CmdOutput>,
    extras: bool,
    pp: Option<ProxyProbe>,
    bkp: bool,
}
impl H {
    fn ok() -> Self {
        let store = InMemoryRegistryStore::new();
        store.load_reg_query(&r_cat(), RegView::Default);
        store.load_reg_query(&r_inet(), RegView::Default);
        Self {
            store,
            ad: CmdOutput::ok(R_AD),
            res: Some(res_ok()),
            ping: Some(ok_ping()),
            srv: None,
            extras: true,
            pp: None,
            bkp: true,
        }
    }
    async fn run(self) -> (Vec<Issue>, Vec<String>, Vec<String>) {
        let mock = MockCommandRunner::new();
        mock.add_response(PHYS, self.ad);
        if let Some(o) = self.srv {
            mock.add_response("-Server '", o);
        }
        if let Some(o) = self.res {
            mock.add_response(PROBE, o);
        }
        if let Some(o) = self.ping {
            mock.add_response("ping.exe", o);
        }
        if self.extras {
            mock.add_healthy_network_extras();
        }
        let probed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = probed.clone();
        let inner = self
            .pp
            .unwrap_or_else(|| Arc::new(|_: &str| Err("refused".into())));
        let md = NetworkModule::with_runner(Arc::new(mock))
            .with_registry(Arc::new(self.store))
            .backing_up_registry(self.bkp)
            .with_proxy_probe(Arc::new(move |e: &str| {
                log.lock().unwrap().push(e.into());
                inner(e)
            }));
        let issues = md.scan(None).await.unwrap();
        (issues, md.not_checked(), probed.lock().unwrap().clone())
    }
}
fn ok_ping() -> CmdOutput {
    CmdOutput::ok(PING_OK)
}
#[tokio::test]
async fn dns_resolver_scan_and_fix() {
    assert!(dns_probe_resolved(&res_ok()) && !dns_probe_resolved(&nxd()));
    let (ok_i, ok_nc, _) = H::ok().run().await;
    assert!(ok_i.is_empty() && ok_nc.is_empty());
    let mut h = H::ok();
    h.res = Some(nxd());
    let bad = h.run().await;
    let i = find(&bad.0, "net_dns_failure");
    assert_eq!((i.severity, i.is_selected), (Severity::Critical, true));
    for (p, exp_ok) in [(res_ok(), true), (nxd(), false)] {
        let m = MockCommandRunner::new();
        m.add_response(PROBE, p);
        m.add_response("ipconfig.exe", CmdOutput::ok(""));
        assert_eq!(
            NetworkModule::with_runner(Arc::new(m))
                .fix("net_dns_failure", None)
                .await
                .is_ok(),
            exp_ok
        );
    }
}

#[tokio::test]
async fn winsock_parser_scan_and_backup_gate() {
    let ps = winsock_catalog_providers(&registry::parse_reg_query(&r_cat())).unwrap();
    assert_eq!(
        (ps.len(), ps.iter().filter(|p| p.for_32_bit).count()),
        (28, 14)
    );
    assert!(winsock_catalog_providers(&registry::parse_reg_query(&r_inet())).is_none());
    let wow = |p: &std::path::Path| {
        p.to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\syswow64\v32.dll")
    };
    let p32 = WinsockProvider {
        path: r"%SystemRoot%\System32\v32.dll".into(),
        for_32_bit: true,
    };
    let p64 = WinsockProvider {
        path: r"%SystemRoot%\System32\v32.dll".into(),
        for_32_bit: false,
    };
    assert!(!provider_is_missing_where(&p32, &wow) && provider_is_missing_where(&p64, &wow));

    let gone = r"C:\Program Files\GoneVPN\gone_lsp.dll";
    let h = H::ok();
    h.store.load_reg_query(
        &cat_name(r"Catalog_Entries64\000000000001", gone),
        RegView::Default,
    );
    let (issues, _, _) = h.run().await;
    let i = find(&issues, "net_winsock_corrupt");
    assert!(!i.is_selected && i.requires_reboot && i.risk_score == RiskScore::High);

    for (fail_bkp, fail_cmd) in [(false, false), (true, false), (false, true)] {
        let bd = TempDir::new("net_ws");
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        store.create_key(WINSOCK_CATALOG, RegView::Default);
        if fail_bkp {
            store.fail_exports_matching("Winsock", "denied");
        }
        m.add_response(
            "netsh.exe",
            if fail_cmd {
                CmdOutput::failed(5, "denied")
            } else {
                CmdOutput::ok("")
            },
        );
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store))
            .with_backup_dir(bd.path().to_path_buf())
            .fix("net_winsock_corrupt", None)
            .await;
        assert_eq!(r.is_ok(), !fail_bkp && !fail_cmd);
        assert_eq!(bkp_n(&bd), usize::from(!fail_bkp));
        assert_eq!(
            m.executed().iter().any(|c| c == "netsh.exe winsock reset"),
            !fail_bkp
        );
    }
}

#[tokio::test]
async fn adapters_scan_repair_and_colliding_ids() {
    let apipa = R_AD.replace("192.168.1.10", "169.254.83.107");
    let ad_off = R_AD.replace(
        r#""status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"]"#,
        r#""status":"Disabled","admin_status":"Down","dhcp":false,"addresses":[]"#,
    );
    let two = parse_physical_adapters(&format!(
        r#"[{{"guid":"{ETH}","status":"Disabled","admin_status":"Down","name":"E 2"}},{{"guid":"{WLAN}","status":"Disabled","admin_status":"Down","name":"E-2"}}]"#
    ));
    assert_ne!(adapter_off_issue_id(&two[0]), adapter_off_issue_id(&two[1]));

    let (ed, eo) = (
        id_of("net_no_dhcp", ETH),
        id_of("net_adapter_disabled", ETH),
    );
    for (ad_json, exp_id) in [(apipa.as_str(), &ed), (ad_off.as_str(), &eo)] {
        let mut h = H::ok();
        h.ad = CmdOutput::ok(ad_json);
        h.res = Some(nxd());
        h.ping = Some(CmdOutput::failed(1, ""));
        let (issues, _, _) = h.run().await;
        let i = find(&issues, exp_id);
        assert!(i.severity == Severity::Warning && i.is_selected);
    }

    let m = MockCommandRunner::new();
    m.add_response(PHYS, CmdOutput::ok(apipa.clone()));
    m.add_response("ipconfig.exe", CmdOutput::ok(""));
    m.add_response_after("ipconfig.exe", PHYS, CmdOutput::ok(R_AD));
    assert!(
        NetworkModule::with_runner(Arc::new(m.clone()))
            .fix(&ed, None)
            .await
            .is_ok()
    );

    let mf = MockCommandRunner::new();
    mf.add_response(PHYS, CmdOutput::ok(ad_off.clone()));
    mf.add_response("Enable-NetAdapter", CmdOutput::ok(""));
    mf.add_response_after("Enable-NetAdapter", PHYS, CmdOutput::ok(R_AD));
    assert!(
        NetworkModule::with_runner(Arc::new(mf))
            .fix(&eo, None)
            .await
            .is_ok()
    );
    assert!(
        NetworkModule::with_runner(Arc::new(MockCommandRunner::with_default_success()))
            .fix("net_offline_warning", None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn static_dns_scan_and_backup_gate() {
    assert_eq!(
        static_dns_servers(
            &registry::parse_reg_query(&tcp_dns("10.0.0.53,10.0.0.54")),
            ETH
        ),
        ["10.0.0.53", "10.0.0.54"]
    );
    assert!(server_timed_out(&srv_to()) && !server_timed_out(&nxd()));

    let mut h = H::ok();
    h.store
        .load_reg_query(&tcp_dns("10.0.0.53"), RegView::Default);
    h.res = Some(nxd());
    h.srv = Some(srv_to());
    let (issues, _, _) = h.run().await;
    let edns = id_of("net_static_dns_dead", ETH);
    assert!(find(&issues, &edns).is_selected && !issues.iter().any(|i| i.id == "net_dns_failure"));

    for v6_fail in [false, true] {
        let bd = TempDir::new("net_dns");
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        m.add_response(PHYS, CmdOutput::ok(R_AD));
        store.load_reg_query(&tcp_dns("10.0.0.53"), RegView::Default);
        if v6_fail {
            store.insert_sz(
                &format!(
                    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{ETH}"
                ),
                "NameServer",
                "2001:db8::53",
            );
            store.fail_exports_matching("tcpip6", "denied");
        } else {
            store.fail_exports_matching("tcpip", "denied");
        }
        m.add_response(PROBE, nxd());
        m.add_response("ResetServerAddresses", CmdOutput::ok(""));
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store))
            .with_backup_dir(bd.path().to_path_buf())
            .fix(&edns, None)
            .await;
        assert!(
            r.is_err()
                && !m
                    .executed()
                    .iter()
                    .any(|c| c.contains("ResetServerAddresses"))
        );
    }

    let mut h = H::ok();
    h.ad = CmdOutput::ok(format!(
        r#"[{{"guid":"{STATIC}","status":"Up","admin_status":"Up","dhcp":false,"addresses":["192.168.1.50"],"name":"Ethernet"}}]"#
    ));
    h.store.insert_sz(
        &format!(r"{TCPIP_INTERFACES_KEY}\{STATIC}"),
        "NameServer",
        "10.0.0.53",
    );
    h.res = Some(nxd());
    h.srv = Some(srv_to());
    assert!(find(&h.run().await.0, &id_of("net_static_dns_dead", STATIC)).advice_only);
}

#[tokio::test]
async fn proxy_pac_scan_and_backup_gate() {
    assert_eq!(
        proxy_endpoints("http=localhost:8080;https=[::1]:8080"),
        ["localhost:8080", "[::1]:8080"]
    );
    assert!(proxy_is_on_this_pc("127.0.0.1:8888") && !proxy_is_on_this_pc("p.corp:8080"));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap().to_string();
    assert_eq!(real_proxy_probe()(&a), Ok(()));
    drop(l);
    assert!(real_proxy_probe()(&a).is_err());

    let l8 = "127.0.0.1:8888";
    for (reg, id) in [
        (wh_flags(3, l8, ""), "net_winhttp_proxy_dead"),
        (i_px(l8), "net_proxy_active"),
    ] {
        let h = H::ok();
        h.store.load_reg_query(&reg, RegView::Default);
        let (issues, _, probed) = h.run().await;
        assert_eq!(probed, [l8]);
        assert!(find(&issues, id).is_selected);

        let bd = TempDir::new("net_px");
        let store = InMemoryRegistryStore::new();
        store.load_reg_query(&reg, RegView::Default);
        store.fail_exports_matching("", "denied");
        let m = MockCommandRunner::new();
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bd.path().to_path_buf())
            .fix(id, None)
            .await;
        assert!(
            r.is_err()
                && store.recorded_writes().is_empty()
                && !m.executed().iter().any(|c| c.contains("reset proxy"))
        );
    }
    let bd = TempDir::new("net_px_rb");
    let store = InMemoryRegistryStore::new();
    store.load_reg_query(&i_px(l8), RegView::Default);
    store.make_write_sticky(INTERNET_SETTINGS_KEY, Some("ProxyEnable"), RegView::Default);
    assert!(
        NetworkModule::with_runner(Arc::new(MockCommandRunner::new()))
            .with_registry(Arc::new(store))
            .with_backup_dir(bd.path().to_path_buf())
            .fix("net_proxy_active", None)
            .await
            .is_err()
            && bkp_n(&bd) == 1
    );
}

#[tokio::test]
async fn nrpt_ncsi_and_not_checked_contracts() {
    let nid = id_of("net_nrpt_dead", NRPT_G);
    let mut h = H::ok();
    h.store.load_reg_query(
        &nrpt_out(NRPT_G, r".\0", 8, Some("0.0.0.0")),
        RegView::Default,
    );
    h.res = Some(nxd());
    assert_eq!(find(&h.run().await.0, &nid).severity, Severity::Critical);
    for fail_bkp in [false, true] {
        let bd = TempDir::new("net_nrpt");
        let store = InMemoryRegistryStore::new();
        store.load_reg_query(
            &nrpt_out(NRPT_G, r".\0", 8, Some("0.0.0.0")),
            RegView::Default,
        );
        if fail_bkp {
            store.fail_exports_matching("", "denied");
        }
        let m = MockCommandRunner::new();
        m.add_response("ipconfig.exe", CmdOutput::ok(""));
        m.add_response(PROBE, nxd());
        let r = NetworkModule::with_runner(Arc::new(m))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bd.path().to_path_buf())
            .fix(&nid, None)
            .await;
        assert_eq!(r.is_ok(), !fail_bkp);
        assert_eq!(!store.recorded_deletes().is_empty(), !fail_bkp);
    }

    let hn = H::ok();
    hn.store
        .insert_dword(NCSI_INTERNET_KEY, NCSI_ACTIVE_PROBING_VALUE, 0);
    assert!(find(&hn.run().await.0, "net_ncsi_probing_disabled").is_selected);

    let ha = H {
        store: InMemoryRegistryStore::new(),
        ad: CmdOutput::failed(5, "denied"),
        res: Some(CmdOutput::failed(1, "")),
        ping: Some(ok_ping()),
        srv: None,
        extras: false,
        pp: None,
        bkp: true,
    };
    ha.store
        .fail_reads_matching(CAT, timed_out("reg.exe", Duration::from_secs(10)));
    for pat in ["Internet Settings", "Connections", "Dnscache", "NlaSvc"] {
        ha.store.fail_reads_matching(pat, "denied");
    }
    let got_nc = ha.run().await.1;
    assert_eq!(got_nc.len(), 10);
    assert!(
        got_nc.iter().any(|n| n == WINSOCK_NOT_CHECKED)
            && got_nc.iter().any(|n| n == capi2::NOT_CHECKED)
    );
}
