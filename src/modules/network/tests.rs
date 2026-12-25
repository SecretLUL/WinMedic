use super::adapters::guid_slug;
use super::winsock::provider_is_missing_where;
use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner, powershell_script, timed_out};
use crate::utils::registry::InMemoryRegistryStore;
use crate::utils::test_tmp::TempDir;

const PROBE: &str = "Resolve-DnsName";
const SRV_P: &str = "-Server '";
const CAT: &str = "Protocol_Catalog9";
const PHYS: &str = "$_.AdminStatus";
const NRPT_Q: &str = "DnsPolicyConfig";
const TCPIP_Q: &str = r"Tcpip\Parameters\Interfaces";
const ETH: &str = "{E9CE66A4-C563-4C8B-B099-1206C25056CE}";
const WLAN: &str = "{7D6A3B1C-0000-0000-0000-000000000001}";
const ETH2: &str = "{7D6A3B1C-0000-0000-0000-000000000002}";
const STATIC: &str = "{11111111-2222-3333-4444-555555555555}";
const WLAN_OFF: &str = r#"{"guid":"{7D6A3B1C-0000-0000-0000-000000000001}","status":"Disabled","admin_status":"Down","dhcp":false,"addresses":[],"name":"WLAN"}"#;
const NRPT_G: &str = "{A1B2C3D4-1111-2222-3333-444444444444}";
const NRPT_CORP: &str = "{B2C3D4E5-1111-2222-3333-444444444444}";
const NRPT_DA: &str = "{C3D4E5F6-1111-2222-3333-444444444444}";
const PROXY_IDS: &[&str] = &[
    "net_winhttp_proxy_dead",
    "net_proxy_active",
    "net_autoconfig_url",
];
const PING_OK: &str = "Antwort von 1.1.1.1: Bytes=32 Zeit=7ms TTL=57";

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
fn ps(s: &str) -> String {
    format!(
        "powershell -NoProfile -NonInteractive -Command {}",
        powershell_script(s)
    )
}
fn find<'a>(issues: &'a [Issue], id: &str) -> &'a Issue {
    issues.iter().find(|i| i.id == id).unwrap()
}
fn line_eq(i: &Issue, l: &str) -> bool {
    i.technical_details.lines().any(|x| x == l)
}
fn line_pre(i: &Issue, p: &str) -> bool {
    i.technical_details.lines().any(|x| x.starts_with(p))
}
fn bkp_n(d: &TempDir) -> usize {
    RegBackupManager::with_dir(d.path().to_path_buf())
        .list_backups()
        .len()
}
fn ok(s: impl Into<String>) -> CmdOutput {
    CmdOutput::ok(s)
}
fn miss() -> CmdOutput {
    CmdOutput::with_output(1, "", "ERROR: unable to find specified key")
}
fn den() -> CmdOutput {
    CmdOutput::failed(5, "Access is denied.")
}
fn err_if(c: bool) -> CmdOutput {
    if c { den() } else { ok("") }
}
fn res_ok() -> CmdOutput {
    ok(load_fx!("powershell_resolve_dns_google.bin"))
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
fn srv_ok() -> CmdOutput {
    ok(load_fx!("powershell_resolve_dns_server.bin"))
}
fn srv_rst() -> CmdOutput {
    CmdOutput::with_output(1, "FAILED|10054,ResolveDnsName|err\r\n", "")
}
fn r_cat() -> String {
    load_fx!("reg_query_winsock_catalog.bin")
}
fn ad_json(items: &[&str]) -> String {
    format!("[{}]", items.join(","))
}
fn r_ad_item() -> &'static str {
    r#"{"guid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"],"name":"Ethernet"}"#
}
fn r_ad() -> String {
    ad_json(&[r_ad_item()])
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
fn apipa() -> String {
    r_ad().replace("192.168.1.10", "169.254.83.107")
}
fn ad_off() -> String {
    r_ad().replace(
        r#""status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"]"#,
        r#""status":"Disabled","admin_status":"Down","dhcp":false,"addresses":[]"#,
    )
}

fn cat_edit(entry: &str, f: impl Fn(&str) -> String) -> String {
    const IT: &str = "    PackedCatalogItem    REG_BINARY    ";
    let (suf, mut inside) = (format!("\\{entry}"), false);
    r_cat()
        .lines()
        .map(|l| {
            if l.starts_with("HKEY_") {
                inside = l.ends_with(&suf);
            }
            match l.strip_prefix(IT) {
                Some(h) if inside => format!("{IT}{}", f(h)),
                _ => l.into(),
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}
fn cat_name(entry: &str, path: &str) -> String {
    cat_edit(entry, |h| {
        let mut b = path.as_bytes().to_vec();
        b.resize(260, 0);
        let e: String = b.iter().map(|x| format!("{x:02X}")).collect();
        format!("{e}{}", &h[e.len()..])
    })
}
fn cat_empty() -> String {
    let mut keep = false;
    r_cat()
        .lines()
        .filter(|l| {
            if l.starts_with("HKEY_") {
                keep = !l.contains(r"\Catalog_Entries\") && !l.contains(r"\Catalog_Entries64\");
            }
            keep
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}
fn prov_of(c: &str) -> Option<Vec<WinsockProvider>> {
    winsock_catalog_providers(&registry::parse_reg_query(c))
}
fn prov(path: &str, for_32_bit: bool) -> WinsockProvider {
    WinsockProvider {
        path: path.into(),
        for_32_bit,
    }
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
fn wh_val(o: &str) -> Option<WinHttpProxy> {
    let k = registry::parse_reg_query(o);
    winhttp_proxy(&registry::find(&k, WINHTTP_KEY, "WinHttpSettings")?.data)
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
    let rep = format!("    NameServer    REG_SZ    {s}\r\n");
    format!(
        "{h}{}",
        t.replacen("    NameServer    REG_SZ    \r\n", &rep, 1)
    )
}
fn nrpt_b(sub: &str, nm: &str, op: u32, dns: Option<&str>, c: Option<&str>) -> String {
    let mut s = format!(
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{sub}\r\n    Version    REG_DWORD    0x2\r\n    Name    REG_MULTI_SZ    {nm}\r\n    ConfigOptions    REG_DWORD    0x{op:x}"
    );
    if let Some(d) = dns {
        s.push_str(&format!("\r\n    GenericDNSServers    REG_SZ    {d}"));
    }
    if let Some(cm) = c {
        s.push_str(&format!("\r\n    Comment    REG_SZ    {cm}"));
    }
    s
}
fn nrpt_out(bs: &[String]) -> String {
    let body: String = bs.iter().map(|b| format!("\r\n{b}\r\n")).collect();
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\r\n{body}"
    )
}
fn ncsi_out(v: u32) -> String {
    format!(
        "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NlaSvc\\Parameters\\Internet\r\n    {NCSI_ACTIVE_PROBING_VALUE}    REG_DWORD    0x{v:x}\r\n"
    )
}

#[derive(Clone, Copy)]
enum Net {
    On,
    Dns,
    Off,
}
#[derive(Clone, Copy)]
enum Rc {
    Ok,
    Bkp,
    NoBkp,
    Rb,
    Ref,
    NoOp,
}

struct Out {
    issues: Vec<Issue>,
    nc: Vec<String>,
    prog: Vec<ModuleProgress>,
    exec: Vec<String>,
    probed: Vec<String>,
}
struct H {
    cat: Option<CmdOutput>,
    cat_to: bool,
    ad: Option<CmdOutput>,
    nrpt: Option<CmdOutput>,
    tcp: Option<CmdOutput>,
    ncsi: Option<CmdOutput>,
    reg: Option<CmdOutput>,
    sp: Option<CmdOutput>,
    res: Option<CmdOutput>,
    ping: Option<CmdOutput>,
    extras: bool,
    pp: Option<ProxyProbe>,
    bkp: bool,
    prior: Option<&'static str>,
}
impl H {
    fn ok() -> Self {
        Self {
            cat: Some(ok(r_cat())),
            cat_to: false,
            ad: Some(ok(r_ad())),
            nrpt: None,
            tcp: None,
            ncsi: None,
            reg: Some(ok(r_inet())),
            sp: None,
            res: Some(res_ok()),
            ping: Some(ok(PING_OK)),
            extras: true,
            pp: None,
            bkp: true,
            prior: None,
        }
    }
    fn net(n: Net) -> Self {
        match n {
            Net::On => Self::ok(),
            Net::Dns => Self {
                res: Some(nxd()),
                ..Self::ok()
            },
            Net::Off => Self {
                res: Some(nxd()),
                ping: Some(CmdOutput::failed(1, "")),
                ..Self::ok()
            },
        }
    }
    async fn run(self) -> Out {
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        if self.cat_to {
            store.fail_reads_matching(CAT, timed_out("reg.exe", Duration::from_secs(10)));
        } else if let Some(ref o) = self.cat {
            if o.success {
                store.load_reg_query(&o.stdout, RegView::Default);
            } else if o.exit_code != Some(1) || registry::is_reg_fatal_error(&o.stderr) {
                store.fail_reads_matching(CAT, "denied");
            }
        }
        let load_or_fail = |opt: &Option<CmdOutput>, pat: &str| {
            if let Some(o) = opt {
                if o.success {
                    store.load_reg_query(&o.stdout, RegView::Default);
                } else if o.exit_code != Some(1)
                    || registry::is_reg_fatal_error(&o.stderr)
                    || registry::is_reg_fatal_error(&o.stdout)
                {
                    store.fail_reads_matching(pat, "denied");
                }
            }
        };
        load_or_fail(&self.nrpt, NRPT_Q);
        load_or_fail(&self.tcp, TCPIP_Q);
        load_or_fail(&self.ncsi, "NlaSvc");
        if let Some(ref o) = self.reg {
            if o.success {
                store.load_reg_query(&o.stdout, RegView::Default);
            } else if o.exit_code != Some(1)
                || registry::is_reg_fatal_error(&o.stderr)
                || registry::is_reg_fatal_error(&o.stdout)
            {
                store.fail_reads_matching("Internet Settings", "denied");
                store.fail_reads_matching("Connections", "denied");
                store.fail_reads_matching("Dnscache", "denied");
                store.fail_reads_matching("NlaSvc", "denied");
            }
        }
        for (p, o) in [
            (PHYS, self.ad),
            (SRV_P, self.sp),
            (PROBE, self.res),
            ("ping.exe", self.ping),
        ] {
            if let Some(out) = o {
                m.add_response(p, out);
            }
        }
        if self.extras {
            m.add_healthy_network_extras();
        }
        let probed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = probed.clone();
        let inner = self
            .pp
            .unwrap_or_else(|| Arc::new(|_: &str| Err("connection refused".into())));
        let md = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store))
            .backing_up_registry(self.bkp)
            .with_proxy_probe(Arc::new(move |e: &str| {
                log.lock().unwrap().push(e.into());
                inner(e)
            }));
        if let Some(n) = self.prior {
            md.not_checked.push(n);
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(200);
        let issues = md.scan(Some(tx)).await.unwrap();
        let mut prog = Vec::new();
        while let Ok(p) = rx.try_recv() {
            prog.push(p);
        }
        Out {
            issues,
            nc: md.not_checked(),
            prog,
            exec: m.executed(),
            probed: probed.lock().unwrap().clone(),
        }
    }
}
async fn bkp_delta(id: &str, f: impl Fn(bool) -> H) {
    assert_eq!(
        find(&f(true).run().await.issues, id).fix_steps.len(),
        find(&f(false).run().await.issues, id).fix_steps.len() + 1
    );
}

#[test]
fn dns_probe_parsers() {
    for (o, e) in [
        (res_ok(), true),
        (nxd(), false),
        (ok(""), false),
        (CmdOutput::with_output(1, "8.8.8.8", ""), false),
    ] {
        assert_eq!(dns_probe_resolved(&o), e);
    }
    assert!(dns_probe_failure(&nxd()).starts_with("DNS_ERROR_RCODE_NAME_ERROR: "));
    assert_eq!(
        dns_probe_failure(&CmdOutput::failed(1, "boom\r\nmore")),
        "no address returned (exit code Some(1)) boom"
    );
}

#[tokio::test]
async fn resolver_and_ps_scripts() {
    let h = H::ok().run().await;
    let s = dns_probe_script("dns.google");
    assert!(
        !h.issues.iter().any(|i| i.id == "net_dns_failure")
            && s.split_whitespace().all(|t| t != "-Server")
            && h.exec.contains(&ps(&s))
    );
    let b = H::net(Net::Dns).run().await;
    let i = find(&b.issues, "net_dns_failure");
    assert_eq!(
        (i.severity, i.risk_score, i.benefit, i.fix_steps.len()),
        (
            Severity::Critical,
            RiskScore::Low,
            Some(RepairBenefit::Internet),
            3
        )
    );
    assert!(i.is_selected && !i.advice_only && !i.requires_reboot);
    for p in [Some(CmdOutput::failed(1, "")), Some(ok("")), None] {
        let o = H { res: p, ..H::ok() }.run().await;
        assert!(o.issues.is_empty() && o.nc.iter().any(|n| n == RESOLVER_NOT_CHECKED));
    }
    let tm = MockCommandRunner::new();
    tm.add_timeout(PROBE, "powershell.exe", Duration::from_secs(20));
    assert_eq!(
        NetworkModule::with_runner(Arc::new(tm))
            .resolver_state()
            .await
            .0,
        Some(false)
    );
    for (p, eok, hosts) in [
        (res_ok(), true, &DNS_PROBE_NAMES[..1]),
        (nxd(), false, DNS_PROBE_NAMES),
    ] {
        let m = MockCommandRunner::new();
        m.add_response(PROBE, p);
        m.add_response("ipconfig.exe", ok(""));
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .fix("net_dns_failure", None)
            .await;
        let mut cs = vec![
            "ipconfig.exe /flushdns".into(),
            "ipconfig.exe /registerdns".into(),
        ];
        cs.extend(hosts.iter().map(|h| ps(&dns_probe_script(h))));
        assert_eq!((r.is_ok(), m.executed()), (eok, cs));
    }
    for s in [
        server_probe_script("10.0.0.53"),
        reset_dns_script("{A'B}"),
        crate::utils::cmd::ps_json_script(ADAPTERS_SCRIPT),
        enable_adapter_script("{A'B}"),
        dns_probe_script("dns.google"),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&s).await,
            0,
            "{s}"
        );
    }
}

#[test]
fn winsock_parser_and_providers() {
    let ps = prov_of(&r_cat()).unwrap();
    assert!(
        ps.len() == 28
            && ps.iter().filter(|p| p.for_32_bit).count() == 14
            && !ps[0].for_32_bit
            && ps[27].for_32_bit
            && ps
                .iter()
                .all(|p| p.path == r"%SystemRoot%\system32\mswsock.dll")
    );
    for (e, p, w) in [
        (r"Catalog_Entries64\000000000013", r"C:\VPN\l64.dll", false),
        (r"Catalog_Entries\000000000013", r"C:\VPN\l32.dll", true),
    ] {
        assert!(prov_of(&cat_name(e, p)).unwrap().contains(&prov(p, w)));
    }
    assert_eq!(prov_of(&cat_empty()), Some(vec![]));
    for raw in [
        cat_edit(r"Catalog_Entries64\000000000001", |h| h[..14].into()),
        cat_edit(r"Catalog_Entries\000000000002", |h| {
            format!("00{}", &h[2..])
        }),
        r_inet(),
        String::new(),
    ] {
        assert_eq!(prov_of(&raw), None);
    }
    for w in [false, true] {
        assert!(!provider_is_missing(&prov(
            r"%SystemRoot%\system32\mswsock.dll",
            w
        )));
        assert!(provider_is_missing(&prov(
            r"%SystemRoot%\system32\no-lsp.dll",
            w
        )));
        assert!(!provider_is_missing(&prov(r"%WINMEDIC_NONE%\l.dll", w)));
    }
    let wow = |p: &std::path::Path| {
        p.to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\syswow64\v32.dll")
    };
    assert!(!provider_is_missing_where(
        &prov(r"%SystemRoot%\System32\v32.dll", true),
        &wow
    ));
    assert!(provider_is_missing_where(
        &prov(r"%SystemRoot%\System32\v32.dll", false),
        &wow
    ));
    let d = TempDir::new("ws_gone");
    let present = d.write_file("ok.dll", b"d").to_string_lossy().into_owned();
    let absent = d.path().join("no.dll").to_string_lossy().into_owned();
    for (p, e) in [
        (present, false),
        (absent, true),
        (format!(r"{}\bad<>?.dll", d.path().display()), false),
    ] {
        assert_eq!(provider_is_missing(&prov(&p, false)), e);
    }
}

#[tokio::test]
async fn winsock_scan_and_repair() {
    let gone = r"C:\Program Files\GoneVPN\gone_lsp.dll";
    let trunc = cat_edit(r"Catalog_Entries64\000000000001", |h| h[..14].into());
    for (c, st) in [
        (ok(r_cat()), 0),
        (ok(cat_name(r"Catalog_Entries64\000000000001", gone)), 1),
        (ok(cat_empty()), 2),
        (ok(""), 3),
        (ok(trunc), 3),
        (miss(), 3),
    ] {
        let o = H {
            cat: Some(c),
            ..H::ok()
        }
        .run()
        .await;
        let f = o.issues.iter().find(|i| i.id == "net_winsock_corrupt");
        let nc = o.nc.iter().any(|n| n == WINSOCK_NOT_CHECKED);
        match st {
            0 => assert!(f.is_none() && !nc),
            1 | 2 => {
                let i = f.unwrap();
                assert!(
                    !nc && !i.is_selected
                        && i.requires_reboot
                        && i.risk_score == RiskScore::High
                        && (st != 1 || line_eq(i, gone))
                );
            }
            _ => assert!(f.is_none() && nc),
        }
    }
    let dmg = cat_name(r"Catalog_Entries64\000000000001", gone);
    bkp_delta("net_winsock_corrupt", |b| H {
        cat: Some(ok(dmg.clone())),
        bkp: b,
        ..H::ok()
    })
    .await;
    for c in [Rc::Ok, Rc::Bkp, Rc::NoBkp, Rc::Ref] {
        let bd = TempDir::new("net_ws");
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        store.create_key(WINSOCK_CATALOG, RegView::Default);
        if matches!(c, Rc::Bkp) {
            store.fail_exports_matching("Winsock", "Access is denied.");
        }
        m.add_response("netsh.exe", err_if(matches!(c, Rc::Ref)));
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bd.path().to_path_buf())
            .backing_up_registry(!matches!(c, Rc::NoBkp))
            .fix("net_winsock_corrupt", None)
            .await;
        let ex = m.executed();
        let rp = ex.iter().position(|x| x == "netsh.exe winsock reset");
        let exported = !store.recorded_exports().is_empty();
        match c {
            Rc::Ok => assert!(r.is_ok() && exported && rp.is_some() && bkp_n(&bd) == 1),
            Rc::Bkp => assert!(r.is_err() && rp.is_none() && bkp_n(&bd) == 0),
            Rc::NoBkp => assert!(r.is_ok() && ex == ["netsh.exe winsock reset"] && bkp_n(&bd) == 0),
            _ => assert!(r.is_err() && exported && rp.is_some() && bkp_n(&bd) == 1),
        }
    }
}

#[test]
fn adapter_parsers_and_colliding_ids() {
    let ad = parse_adapters(&r_ad());
    assert!(
        ad[0].name == "Ethernet"
            && ad[0].dhcp
            && !ad[0].dhcp_failed()
            && parse_adapters(&apipa())[0].dhcp_failed()
    );
    let off = parse_physical_adapters(&ad_off());
    assert!(
        off[0].switched_off()
            && parse_adapters(&ad_off()).is_empty()
            && parse_physical_adapters("not json").is_empty()
    );
    for (item, fail, usable) in [
        (
            r#"{"guid":"{A}","status":"Up","admin_status":"Up","dhcp":false,"addresses":["169.254.10.20"],"name":"E2"}"#,
            false,
            false,
        ),
        (
            r#"{"guid":"{A}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["169.254.1.1","192.168.1.20"],"name":"W"}"#,
            false,
            true,
        ),
        (
            r#"{"guid":"{A}","status":"Up","admin_status":"Up","dhcp":true,"addresses":[],"name":"W"}"#,
            false,
            false,
        ),
        (
            r#"{"guid":"{A}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["169.254.1.1"],"name":"LAN | Dock"}"#,
            true,
            false,
        ),
    ] {
        let a = &parse_adapters(item)[0];
        assert_eq!((a.dhcp_failed(), a.has_usable_address()), (fail, usable));
    }
    let odd = parse_physical_adapters(r#"{"guid":"{A}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["169.254.1.1"],"name":"LAN | Dock"}"#).remove(0);
    assert_eq!(
        (odd.name.as_str(), no_dhcp_issue_id(&odd).as_str()),
        ("LAN | Dock", "net_no_dhcp_a")
    );
    let two = parse_physical_adapters(&format!(
        r#"[{{"guid":"{ETH}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"],"name":"E 2"}},{{"guid":"{ETH2}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["169.254.7.7"],"name":"E-2"}}]"#
    ));
    assert!(
        no_dhcp_issue_id(&two[0]) != no_dhcp_issue_id(&two[1])
            && adapter_off_issue_id(&two[0]) != adapter_off_issue_id(&two[1])
            && dead_dns_issue_id(&two[0]) != dead_dns_issue_id(&two[1])
    );
    let cjk = parse_physical_adapters(
        r#"[{"guid":"{1}","status":"Disabled","admin_status":"Down","name":"以太网"},{"guid":"{2}","status":"Disabled","admin_status":"Down","name":"无线网"}]"#,
    );
    assert_ne!(adapter_off_issue_id(&cjk[0]), adapter_off_issue_id(&cjk[1]));
}

#[tokio::test]
async fn adapter_scan_and_repair() {
    let br = ad_json(&[
        r#"{"guid":"{E9CE66A4-C563-4C8B-B099-1206C25056CE}","status":"Up","admin_status":"Up","dhcp":false,"addresses":[],"name":"Ethernet"}"#,
        WLAN_OFF,
    ]);
    let ad2 = ad_json(&[
        r_ad_item(),
        r#"{"guid":"{7D6A3B1C-0000-0000-0000-000000000002}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["169.254.7.7"],"name":"E2"}"#,
    ]);
    let w2 = ad_json(&[r_ad_item(), WLAN_OFF]);
    let (ed, eo, wo, e2d) = (
        id_of("net_no_dhcp", ETH),
        id_of("net_adapter_disabled", ETH),
        id_of("net_adapter_disabled", WLAN),
        id_of("net_no_dhcp", ETH2),
    );
    let cmd = ps(&crate::utils::cmd::ps_json_script(ADAPTERS_SCRIPT));
    let (w, i) = (Severity::Warning, Severity::Info);
    for (o, net, exp) in [
        (ok(r_ad()), Net::On, None),
        (ok(apipa()), Net::Off, Some((&ed, w, true))),
        (ok(r_ad()), Net::Off, None),
        (ok(ad2), Net::On, Some((&e2d, i, false))),
        (ok(ad_off()), Net::Off, Some((&eo, w, true))),
        (ok(w2), Net::On, Some((&wo, i, false))),
        (ok(br.clone()), Net::On, Some((&wo, i, false))),
        (ok(br.clone()), Net::Dns, Some((&wo, i, false))),
        (ok(br), Net::Off, Some((&wo, w, true))),
        (CmdOutput::failed(1, "d"), Net::Off, None),
    ] {
        let fail = !o.success;
        let r = H {
            ad: Some(o),
            ..H::net(net)
        }
        .run()
        .await;
        // Addresses and disabled state come from one PowerShell invocation.
        assert_eq!(r.exec.iter().filter(|c| **c == cmd).count(), 1);
        let nc = r.nc.iter().any(|n| n == ADAPTERS_NOT_CHECKED);
        match exp {
            Some((id, sev, sel)) => {
                let f = find(&r.issues, id);
                assert!(
                    !nc && f.severity == sev
                        && f.is_selected == sel
                        && !r.issues.iter().any(|x| x.id == "net_offline_warning")
                );
            }
            None if matches!(net, Net::Off) => {
                let f = find(&r.issues, "net_offline_warning");
                assert!(f.advice_only && !f.is_selected && nc == fail);
            }
            None => assert!(!nc && !r.issues.iter().any(|x| x.id == "net_offline_warning")),
        }
    }
    let fix_ad = |bef: String, tr: &str, out: CmdOutput, aft: String| {
        let m = MockCommandRunner::new();
        m.add_response(PHYS, ok(bef));
        m.add_response(tr, out);
        m.add_response_after(tr, PHYS, ok(aft));
        m
    };
    let b2 = format!(
        r#"[{{"guid":"{ETH}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"],"name":"E2"}},{{"guid":"{ETH2}","status":"Disabled","admin_status":"Down","dhcp":false,"addresses":[],"name":"E-2"}}]"#
    );
    let a2 = format!(
        r#"[{{"guid":"{ETH}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.10"],"name":"E2"}},{{"guid":"{ETH2}","status":"Up","admin_status":"Up","dhcp":true,"addresses":["192.168.1.20"],"name":"E-2"}}]"#
    );
    for (id, m, eok, mid_cmd) in [
        (
            &ed,
            fix_ad(apipa(), "ipconfig.exe", ok(""), r_ad()),
            true,
            "ipconfig.exe /renew Ethernet".into(),
        ),
        (
            &ed,
            fix_ad(apipa(), "ipconfig.exe", ok(""), apipa()),
            false,
            "ipconfig.exe /renew Ethernet".into(),
        ),
        (
            &eo,
            fix_ad(ad_off(), "Enable-NetAdapter", ok(""), r_ad()),
            true,
            ps(&enable_adapter_script(ETH)),
        ),
        (
            &eo,
            fix_ad(ad_off(), "Enable-NetAdapter", den(), ad_off()),
            false,
            ps(&enable_adapter_script(ETH)),
        ),
        (
            &id_of("net_adapter_disabled", ETH2),
            fix_ad(b2, "Enable-NetAdapter", ok(""), a2),
            true,
            ps(&enable_adapter_script(ETH2)),
        ),
    ] {
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .fix(id, None)
            .await;
        assert_eq!(
            (r.is_ok(), m.executed()),
            (eok, vec![cmd.clone(), mid_cmd, cmd.clone()])
        );
    }
    let m = MockCommandRunner::with_default_success();
    assert!(
        NetworkModule::with_runner(Arc::new(m.clone()))
            .fix("net_offline_warning", None)
            .await
            .is_err()
            && m.executed().is_empty()
    );
}

#[tokio::test]
async fn static_dns_scan_and_repair() {
    let two = registry::parse_reg_query(&tcp_dns("10.0.0.53,10.0.0.54"));
    assert!(static_dns_servers(&registry::parse_reg_query(&r_tcp()), ETH).is_empty());
    assert_eq!(static_dns_servers(&two, ETH), ["10.0.0.53", "10.0.0.54"]);
    let f = |c: &str| CmdOutput::with_output(1, format!("FAILED|{c},ResolveDnsName|e\r\n"), "");
    for (o, e) in [
        (srv_to(), true),
        (srv_rst(), true),
        (f("10061"), true),
        (f("10065"), true),
        (srv_ok(), false),
        (nxd(), false),
        (f("DNS_ERROR_RCODE_REFUSED"), false),
        (CmdOutput::failed(1, ""), false),
    ] {
        assert_eq!(server_timed_out(&o), e);
    }

    let (sad, stcp) = (
        format!(
            r#"[{{"guid":"{STATIC}","status":"Up","admin_status":"Up","dhcp":false,"addresses":["192.168.1.50"],"name":"Ethernet"}}]"#
        ),
        format!(
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{STATIC}\r\n    NameServer    REG_SZ    10.0.0.53\r\n\r\n"
        ),
    );
    let (edns, sdns) = (
        id_of("net_static_dns_dead", ETH),
        id_of("net_static_dns_dead", STATIC),
    );
    for (ad, tcp, net, pr, probed, exp) in [
        (
            r_ad(),
            tcp_dns("10.0.0.53,10.0.0.54"),
            Net::Dns,
            srv_to(),
            &["10.0.0.53", "10.0.0.54"][..],
            Some((&edns, true, "NameServer: 10.0.0.53,10.0.0.54")),
        ),
        (
            r_ad(),
            tcp_dns("127.0.0.1"),
            Net::Dns,
            srv_rst(),
            &["127.0.0.1"],
            Some((&edns, true, "NameServer: 127.0.0.1")),
        ),
        (
            r_ad(),
            tcp_dns("1.1.1.1"),
            Net::Dns,
            srv_ok(),
            &["1.1.1.1"],
            None,
        ),
        (
            r_ad(),
            tcp_dns("1.1.1.1"),
            Net::Off,
            srv_to(),
            &["1.1.1.1"],
            None,
        ),
        (
            r_ad(),
            tcp_dns("10.0.0.53,10.0.0.54"),
            Net::On,
            srv_to(),
            &[],
            None,
        ),
        (
            sad.clone(),
            stcp.clone(),
            Net::Dns,
            srv_to(),
            &["10.0.0.53"],
            Some((&sdns, false, "EnableDHCP: 0")),
        ),
    ] {
        let o = H {
            ad: Some(ok(ad)),
            tcp: Some(ok(tcp)),
            sp: Some(pr),
            ..H::net(net)
        }
        .run()
        .await;
        let got: Vec<String> = o.exec.into_iter().filter(|c| c.contains(SRV_P)).collect();
        assert_eq!(
            got,
            probed
                .iter()
                .map(|s| ps(&server_probe_script(s)))
                .collect::<Vec<_>>()
        );
        match exp {
            None => assert!(
                !o.issues
                    .iter()
                    .any(|i| i.id.starts_with("net_static_dns_dead_"))
            ),
            Some((id, sel, ln)) => {
                let i = find(&o.issues, id);
                assert!(
                    i.is_selected == sel
                        && i.advice_only == !sel
                        && line_eq(i, ln)
                        && !o.issues.iter().any(|x| x.id == "net_dns_failure")
                );
            }
        }
    }
    for (c, v6, id, g) in [
        (Rc::Ok, false, &edns, ETH),
        (Rc::Bkp, false, &edns, ETH),
        (Rc::Bkp, true, &edns, ETH),
        (Rc::Rb, false, &edns, ETH),
        (Rc::NoOp, false, &edns, ETH),
        (Rc::Ref, false, &sdns, STATIC),
    ] {
        let bd = TempDir::new("net_dns");
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        let (ad, tcp) = if g == STATIC {
            (sad.clone(), stcp.clone())
        } else {
            (r_ad(), tcp_dns("10.0.0.53"))
        };
        m.add_response(PHYS, ok(ad));
        store.load_reg_query(&tcp, RegView::Default);
        if v6 {
            store.insert_sz(
                &format!(
                    r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{g}"
                ),
                "NameServer",
                "2001:db8::53",
            );
            store.fail_exports_matching("tcpip6", "Access is denied.");
        } else if matches!(c, Rc::Bkp) {
            store.fail_exports_matching("tcpip", "Access is denied.");
        }
        m.add_response("ResetServerAddresses", ok(""));
        m.add_response(
            PROBE,
            if matches!(c, Rc::NoOp) {
                res_ok()
            } else {
                nxd()
            },
        );
        m.add_response_after("ResetServerAddresses", PROBE, res_ok());
        if !matches!(c, Rc::Bkp | Rc::Rb) && g != STATIC {
            // ResetServerAddresses is a PowerShell command outside RegistryStore;
            // wrap the runner to clear NameServer from `store` only if it actually runs.
            struct ClearDnsOnReset {
                inner: Arc<MockCommandRunner>,
                store: InMemoryRegistryStore,
                guid: String,
            }
            #[async_trait::async_trait]
            impl CommandRunner for ClearDnsOnReset {
                async fn run(
                    &self,
                    program: &str,
                    args: &[&str],
                    timeout: Duration,
                ) -> Result<CmdOutput, String> {
                    let out = self.inner.run(program, args, timeout).await?;
                    if args.iter().any(|a| a.contains("ResetServerAddresses")) {
                        let key = format!(r"{TCPIP_INTERFACES_KEY}\{}", self.guid);
                        self.store.insert_sz(&key, "NameServer", "");
                    }
                    Ok(out)
                }
                async fn run_streaming(
                    &self,
                    program: &str,
                    args: &[&str],
                    tx: Option<Sender<String>>,
                    timeout: Duration,
                ) -> Result<CmdOutput, String> {
                    self.inner.run_streaming(program, args, tx, timeout).await
                }
            }
            let runner: Arc<dyn CommandRunner> = Arc::new(ClearDnsOnReset {
                inner: Arc::new(m.clone()),
                store: store.clone(),
                guid: g.to_string(),
            });
            let r = NetworkModule::with_runner(runner)
                .with_registry(Arc::new(store.clone()))
                .with_backup_dir(bd.path().to_path_buf())
                .fix(id, None)
                .await;
            let ex = m.executed();
            let rp = ex.iter().position(|x| x == &ps(&reset_dns_script(g)));
            let exported = !store.recorded_exports().is_empty();
            match c {
                Rc::Ok => assert!(r.is_ok() && exported && rp.is_some() && bkp_n(&bd) == 1),
                Rc::NoOp => assert!(r.is_ok() && !exported && rp.is_none() && bkp_n(&bd) == 0),
                _ => assert!(r.is_err() && !exported && rp.is_none() && bkp_n(&bd) == 0),
            }
            continue;
        }
        m.add_response("ResetServerAddresses", ok(""));
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bd.path().to_path_buf())
            .fix(id, None)
            .await;
        let ex = m.executed();
        let rp = ex.iter().position(|x| x == &ps(&reset_dns_script(g)));
        let exported = !store.recorded_exports().is_empty();
        match c {
            Rc::Ok => assert!(exported && rp.is_some() && bkp_n(&bd) == 1),
            Rc::Bkp => {
                assert!(r.is_err() && rp.is_none() && (v6 || bkp_n(&bd) == 0))
            }
            Rc::Rb => assert!(r.is_err() && exported && rp.is_some() && bkp_n(&bd) == 1),
            Rc::NoOp => assert!(r.is_ok() && !exported && rp.is_none() && bkp_n(&bd) == 0),
            _ => assert!(r.is_err() && !exported && rp.is_none() && bkp_n(&bd) == 0),
        }
    }
}

#[test]
fn proxy_and_pac_parsers() {
    assert!(wh_val(&r_wh()).is_none() && wh_val(&wh_flags(1, "stale:8080", "<local>")).is_none());
    assert_eq!(
        wh_val(&wh_flags(3, "p:8080", "<local>"))
            .unwrap()
            .restore_command(),
        "netsh winhttp set proxy proxy-server=\"p:8080\" bypass-list=\"<local>\""
    );
    assert_eq!(
        wh_val(&wh_flags(3, "127.0.0.1:8888", ""))
            .unwrap()
            .restore_command(),
        "netsh winhttp set proxy proxy-server=\"127.0.0.1:8888\""
    );
    for &(i, eps, loc) in &[
        ("proxy:8080", &["proxy:8080"][..], false),
        ("HTTP://proxy:8080/", &["proxy:8080"], false),
        ("HTTPS://proxy/", &["proxy:80"], false),
        ("HTTP://[::1]:8080", &["[::1]:8080"], true),
        (
            "http=localhost:8080;https=[::1]:8080",
            &["localhost:8080", "[::1]:8080"],
            true,
        ),
        (
            "http=127.0.0.1:8080;https=p.corp:8080",
            &["127.0.0.1:8080", "p.corp:8080"],
            false,
        ),
        ("http=a:3128;https=a:3128", &["a:3128"], false),
        (";", &[], false),
        ("прокси:8080", &["прокси:8080"], false),
    ] {
        assert_eq!(proxy_endpoints(i), eps);
        assert_eq!(proxy_is_on_this_pc(i), loc);
    }
    for &(u, ep, loc) in &[
        ("http://127.0.0.1:8888/p.pac", Some("127.0.0.1:8888"), true),
        (
            "HTTPS://pac.corp:8443/p.pac?v=1",
            Some("pac.corp:8443"),
            false,
        ),
        ("https://[::1]/pac", Some("[::1]:443"), true),
        ("http://u:p@p.corp:3128/pac", Some("p.corp:3128"), false),
        ("file:///C:/p.pac", None, false),
        ("", None, false),
    ] {
        assert_eq!(
            (pac_url_endpoint(u).as_deref(), pac_url_is_on_this_pc(u)),
            (ep, loc)
        );
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap().to_string();
    assert_eq!(real_proxy_probe()(&a), Ok(()));
    drop(l);
    assert!(real_proxy_probe()(&a).is_err());
}

#[tokio::test]
async fn proxy_and_pac_scan_and_repair() {
    let (wh, u, p) = (
        "net_winhttp_proxy_dead",
        "net_proxy_active",
        "net_autoconfig_url",
    );
    let (lo, md, on, off) = (RiskScore::Low, RiskScore::Medium, Net::On, Net::Off);
    let (rf, to) = (Err("refused"), Err("timed out"));
    let (l8, p8, pl, pr) = (
        "127.0.0.1:8888",
        "p:8080",
        "http://127.0.0.1:8888/p.pac",
        "https://pac.c/p.pac",
    );
    let cases = [
        (r_wh(), on, Ok(()), None, &[][..]),
        (wh_flags(3, p8, "<local>"), on, Ok(()), None, &[p8]),
        (
            wh_flags(3, "http=127.0.0.1:8888;https=127.0.0.1:8889", ""),
            on,
            rf,
            Some((wh, lo, true)),
            &[l8, "127.0.0.1:8889"],
        ),
        (wh_flags(3, p8, ""), on, to, Some((wh, md, false)), &[]),
        (wh_flags(3, p8, ""), off, rf, None, &[]),
        (r_inet(), on, rf, None, &[]),
        (i_px("p:3128"), on, Ok(()), None, &["p:3128"]),
        (i_px(l8), on, rf, Some((u, lo, true)), &[l8]),
        (
            i_px("http=127.0.0.1:8888;https=p:8443"),
            on,
            rf,
            Some((u, md, false)),
            &[],
        ),
        (i_px("p:3128"), off, rf, None, &[]),
        (i_px(l8), off, rf, Some((u, lo, true)), &[l8]),
        (i_pac(pr), on, Ok(()), None, &["pac.c:443"]),
        (i_pac(pl), on, rf, Some((p, lo, true)), &[l8]),
        (i_pac(pr), on, to, Some((p, md, false)), &[]),
        (i_pac(pr), off, rf, None, &[]),
        (i_pac(pl), off, rf, Some((p, lo, true)), &[l8]),
        (i_pac("file:///C:/p.pac"), on, rf, None, &[]),
    ];
    for (reg, net, pr, d, ask) in cases {
        let pe = pr.map_err(str::to_string);
        let o = H {
            reg: Some(ok(reg)),
            pp: Some(Arc::new(move |_: &str| pe.clone())),
            ..H::net(net)
        }
        .run()
        .await;
        if !ask.is_empty() || d.is_none() {
            assert_eq!(o.probed, ask);
        }
        assert!(!matches!(net, Net::Off) || o.issues.iter().any(|i| i.id == "net_offline_warning"));
        match d {
            None => assert!(!o.issues.iter().any(|i| PROXY_IDS.contains(&i.id.as_str()))),
            Some((id, rk, sel)) => {
                let i = find(&o.issues, id);
                assert!(
                    i.severity == Severity::Warning
                        && i.risk_score == rk
                        && i.is_selected == sel
                        && !i.requires_reboot
                );
            }
        }
    }
    let both = i_px(l8).replace("    ProxyEnable    REG_DWORD    0x1\r\n", "    ProxyEnable    REG_DWORD    0x1\r\n    AutoConfigURL    REG_SZ    http://127.0.0.1:9999/p.pac\r\n");
    let part = H {
        reg: Some(ok(both.clone())),
        pp: Some(Arc::new(|e: &str| {
            if e == "127.0.0.1:8888" {
                Ok(())
            } else {
                Err("no".into())
            }
        })),
        ..H::ok()
    }
    .run()
    .await;
    assert!(!part.issues.iter().any(|i| i.id == u) && part.issues.iter().any(|i| i.id == p));
    let dead = H {
        reg: Some(ok(both)),
        ..H::ok()
    }
    .run()
    .await;
    assert!(dead.issues.iter().any(|i| i.id == u) && dead.issues.iter().any(|i| i.id == p));
    for (id, reg) in [(wh, wh_flags(3, l8, "")), (u, i_px(l8)), (p, i_pac(pl))] {
        bkp_delta(id, |b| H {
            reg: Some(ok(reg.clone())),
            bkp: b,
            ..H::ok()
        })
        .await;
    }
    for (id, bk, tr, ex_c, brk, _cln) in [
        (
            wh,
            WINHTTP_KEY,
            "reset proxy",
            "netsh.exe winhttp reset proxy".into(),
            wh_flags(3, p8, ""),
            r_wh(),
        ),
        (
            u,
            INTERNET_SETTINGS_KEY,
            "add",
            String::new(),
            i_px(l8),
            r_inet(),
        ),
        (
            p,
            INTERNET_SETTINGS_KEY,
            "delete",
            String::new(),
            i_pac(pl),
            r_inet(),
        ),
    ] {
        for c in [Rc::Ok, Rc::Bkp, Rc::NoBkp, Rc::Rb, Rc::Ref] {
            let bd = TempDir::new("net_px");
            let m = MockCommandRunner::new();
            let store = InMemoryRegistryStore::new();
            store.load_reg_query(&brk, RegView::Default);
            if matches!(c, Rc::Bkp) {
                store.fail_exports_matching("", "Access is denied.");
            }
            if tr == "reset proxy" {
                m.add_response(tr, err_if(matches!(c, Rc::Ref)));
            } else if tr == "add" {
                if matches!(c, Rc::Ref) {
                    store.fail_writes_matching("", "Access is denied.");
                } else if matches!(c, Rc::Rb) {
                    store.make_write_sticky(
                        INTERNET_SETTINGS_KEY,
                        Some("ProxyEnable"),
                        RegView::Default,
                    );
                }
            } else if tr == "delete" {
                if matches!(c, Rc::Ref) {
                    store.fail_deletes_matching("", "Access is denied.");
                } else if matches!(c, Rc::Rb) {
                    store.make_delete_sticky(
                        INTERNET_SETTINGS_KEY,
                        Some("AutoConfigURL"),
                        RegView::Default,
                    );
                }
            }
            let r = NetworkModule::with_runner(Arc::new(m.clone()))
                .with_registry(Arc::new(store.clone()))
                .with_backup_dir(bd.path().to_path_buf())
                .backing_up_registry(!matches!(c, Rc::NoBkp))
                .fix(id, None)
                .await;
            let exported = !store.recorded_exports().is_empty();
            let mutated = if tr == "reset proxy" {
                m.executed().iter().any(|x| x == &ex_c)
            } else if tr == "add" {
                !store.recorded_writes().is_empty()
            } else {
                !store.recorded_deletes().is_empty()
            };
            let _ = bk;
            match c {
                Rc::Ok => assert!(
                    exported && mutated && bkp_n(&bd) == 1 && (tr == "reset proxy" || r.is_ok())
                ),
                Rc::Bkp => assert!(r.is_err() && !mutated && bkp_n(&bd) == 0),
                Rc::NoBkp => assert!(
                    !exported && mutated && bkp_n(&bd) == 0 && (tr == "reset proxy" || r.is_ok())
                ),
                Rc::Rb => assert!(r.is_err() && exported && mutated && bkp_n(&bd) == 1),
                Rc::Ref => assert!(r.is_err() && exported && bkp_n(&bd) == 1),
                Rc::NoOp => {}
            }
        }
    }
}

#[tokio::test]
async fn nrpt_parser_scan_and_repair() {
    let out = nrpt_out(&[
        nrpt_b(NRPT_G, r".\0", 8, Some("0.0.0.0"), Some("KS")),
        nrpt_b(NRPT_CORP, r".corp.local\0", 8, Some("10.50.0.10"), None),
        nrpt_b(NRPT_DA, r".\0", 2, None, Some("DA")),
        nrpt_b("Empty", r".\0", 8, Some(""), None),
        nrpt_b("Loop", r".\0", 8, Some("127.0.0.1;::1"), None),
        nrpt_b("Rem", r".\0", 8, Some("10.64.0.1;10.64.0.2"), None),
        nrpt_b("Dnssec", r".\0", 1, None, None),
        nrpt_b("Off", r".\0", 0, Some("10.64.0.1"), None),
        nrpt_b("Bad", r".\0", 8, Some("x"), None),
        nrpt_b("V6Z", r".\0", 8, Some("::"), None),
    ]);
    let rules = parse_nrpt_rules(&registry::parse_reg_query(&out));
    let by = |n: &str| rules.iter().find(|r| r.subkey_name == n).unwrap();
    let bh = Some(NrptServersKind::Blackhole);
    assert!(
        by(NRPT_G).comment.as_deref() == Some("KS")
            && nrpt_issue_id(by(NRPT_G)) == id_of("net_nrpt_dead", NRPT_G)
    );
    for (n, k) in [
        (NRPT_G, bh.clone()),
        (NRPT_CORP, None),
        (NRPT_DA, None),
        ("Empty", bh.clone()),
        ("Bad", bh.clone()),
        ("V6Z", bh),
        ("Dnssec", None),
        ("Off", None),
        (
            "Loop",
            Some(NrptServersKind::Loopback(vec![
                "127.0.0.1".into(),
                "::1".into(),
            ])),
        ),
        (
            "Rem",
            Some(NrptServersKind::Remote(vec![
                "10.64.0.1".into(),
                "10.64.0.2".into(),
            ])),
        ),
    ] {
        assert_eq!(by(n).catch_all_generic_dns(), k, "{n}");
    }

    let rule = |s: Option<&str>| ok(nrpt_out(&[nrpt_b(NRPT_G, r".\0", 8, s, Some("VPN"))]));
    let legit = ok(nrpt_out(&[
        nrpt_b(NRPT_CORP, r".corp.local\0", 8, Some("10.50.0.10"), None),
        nrpt_b(NRPT_DA, r".\0", 0xa, Some(""), Some("DA")),
        nrpt_b("Dnssec", r".\0", 1, None, None),
    ]));
    let (rpath, nid) = (
        format!(r"{NRPT_KEY}\{NRPT_G}"),
        id_of("net_nrpt_dead", NRPT_G),
    );
    let (on, dns, off) = (Net::On, Net::Dns, Net::Off);
    let to = srv_to();
    let cases = [
        (rule(Some("")), dns, None, 1, false),
        (rule(Some("0.0.0.0")), dns, None, 1, false),
        (rule(None), dns, None, 1, false),
        (rule(Some("0.0.0.0")), off, None, 2, false),
        (rule(Some("0.0.0.0")), on, None, 2, false),
        (rule(Some("127.0.0.1")), on, Some(to.clone()), 0, false),
        (rule(Some("127.0.0.1")), dns, Some(to.clone()), 1, false),
        (rule(Some("127.0.0.1")), off, Some(to.clone()), 2, false),
        (rule(Some("127.0.0.53")), dns, Some(srv_rst()), 1, false),
        (rule(Some("10.64.0.1")), on, Some(to.clone()), 0, false),
        (rule(Some("10.64.0.1")), off, Some(to.clone()), 0, false),
        (rule(Some("10.64.0.1")), dns, Some(srv_ok()), 0, false),
        (rule(Some("10.64.0.1")), dns, Some(to.clone()), 1, false),
        (legit, dns, Some(to), 0, false),
        (miss(), on, None, 0, false),
        (den(), on, None, 0, true),
    ];
    for (nrpt, net, pr, st, nc) in cases {
        let o = H {
            nrpt: Some(nrpt),
            tcp: Some(ok(r_tcp())),
            sp: pr,
            ..H::net(net)
        }
        .run()
        .await;
        assert_eq!(o.nc.iter().any(|n| n == NRPT_NOT_CHECKED), nc);
        match st {
            0 => assert!(!o.issues.iter().any(|i| i.id.starts_with("net_nrpt_dead_"))),
            1 => assert!(
                find(&o.issues, &nid).severity == Severity::Critical
                    && find(&o.issues, &nid).is_selected
                    && !o.issues.iter().any(|x| x.id == "net_dns_failure")
            ),
            _ => assert!(
                find(&o.issues, &nid).severity == Severity::Warning
                    && !find(&o.issues, &nid).is_selected
            ),
        }
    }
    let (ks, corp, rem) = (
        nrpt_b(NRPT_G, r".\0", 8, Some("0.0.0.0"), Some("KS")),
        nrpt_b(NRPT_CORP, r".corp.local\0", 8, Some("10.50.0.10"), None),
        nrpt_b(NRPT_G, r".\0", 8, Some("10.64.0.1"), None),
    );
    for c in [Rc::Ok, Rc::Bkp, Rc::NoBkp, Rc::Rb, Rc::Ref, Rc::NoOp] {
        let bd = TempDir::new("net_nrpt");
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        let bef = match c {
            Rc::Ok => nrpt_out(&[ks.clone(), corp.clone()]),
            Rc::NoOp => nrpt_out(&[rem.clone()]),
            _ => nrpt_out(&[ks.clone()]),
        };
        store.load_reg_query(&bef, RegView::Default);
        if matches!(c, Rc::Bkp) {
            store.fail_exports_matching("", "Access is denied.");
        }
        if matches!(c, Rc::Ref) {
            store.fail_deletes_matching("", "Access is denied.");
        }
        if matches!(c, Rc::Rb) {
            store.make_delete_sticky(&rpath, None, RegView::Default);
        }
        m.add_response("ipconfig.exe", ok(""));
        m.add_response(
            PROBE,
            if matches!(c, Rc::NoOp) {
                res_ok()
            } else {
                nxd()
            },
        );
        let r = NetworkModule::with_runner(Arc::new(m.clone()))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bd.path().to_path_buf())
            .backing_up_registry(!matches!(c, Rc::NoBkp))
            .fix(&nid, None)
            .await;
        let ex = m.executed();
        let exported = !store.recorded_exports().is_empty();
        let deleted = !store.recorded_deletes().is_empty();
        let flushed = ex.iter().any(|x| x == "ipconfig.exe /flushdns");
        assert_eq!(flushed, matches!(c, Rc::Ok | Rc::NoBkp));
        match c {
            Rc::Ok => assert!(r.is_ok() && exported && deleted && bkp_n(&bd) == 1),
            Rc::Bkp => assert!(r.is_err() && !deleted && bkp_n(&bd) == 0),
            Rc::NoBkp => assert!(r.is_ok() && !exported && deleted && bkp_n(&bd) == 0),
            Rc::Rb => assert!(r.is_err() && exported && deleted && bkp_n(&bd) == 1),
            Rc::Ref => assert!(r.is_err() && exported && bkp_n(&bd) == 1),
            Rc::NoOp => assert!(r.is_ok() && !exported && !deleted && bkp_n(&bd) == 0),
        }
    }
}

#[tokio::test]
async fn ncsi_and_not_checked_notes() {
    let pre = format!(r"{NCSI_INTERNET_KEY}\{NCSI_ACTIVE_PROBING_VALUE} = 0");
    for (o, found, nc) in [
        (ok(ncsi_out(0)), true, false),
        (ok(ncsi_out(1)), false, false),
        (miss(), false, false),
        (den(), false, true),
    ] {
        let s = H {
            ncsi: Some(o),
            ..H::ok()
        }
        .run()
        .await;
        let i = s
            .issues
            .iter()
            .find(|x| x.id == "net_ncsi_probing_disabled");
        assert!(
            i.is_some() == found
                && s.nc.as_slice() == if nc { &[NCSI_NOT_CHECKED][..] } else { &[] }
        );
        assert!(
            i.is_none_or(|x| x.severity == Severity::Warning && x.is_selected && line_pre(x, &pre))
        );
    }
    bkp_delta("net_ncsi_probing_disabled", |b| H {
        ncsi: Some(ok(ncsi_out(0))),
        bkp: b,
        ..H::ok()
    })
    .await;
    for c in [Rc::Ok, Rc::Bkp, Rc::NoBkp, Rc::Rb, Rc::Ref, Rc::NoOp] {
        let d = TempDir::new("net_ncsi");
        let bp = if matches!(c, Rc::Bkp) {
            let f = d.path().join("f");
            std::fs::write(&f, b"x").unwrap();
            f
        } else {
            d.path().to_path_buf()
        };
        let m = MockCommandRunner::new();
        let store = InMemoryRegistryStore::new();
        if !matches!(c, Rc::NoOp) {
            store.insert_dword(NCSI_INTERNET_KEY, NCSI_ACTIVE_PROBING_VALUE, 0);
        }
        if matches!(c, Rc::Ref) {
            store.fail_writes_matching("", "Access is denied.");
        }
        if matches!(c, Rc::Rb) {
            store.make_write_sticky(
                NCSI_INTERNET_KEY,
                Some(NCSI_ACTIVE_PROBING_VALUE),
                RegView::Default,
            );
        }
        let r = NetworkModule::with_runner(Arc::new(m))
            .with_registry(Arc::new(store.clone()))
            .with_backup_dir(bp.clone())
            .backing_up_registry(!matches!(c, Rc::NoBkp))
            .fix("net_ncsi_probing_disabled", None)
            .await;
        let wrote = !store.recorded_writes().is_empty();
        let recs = RegBackupManager::with_dir(bp).list_backups();
        match c {
            Rc::Ok => {
                assert!(
                    r.is_ok() && wrote && recs.len() == 1 && recs[0].key_path == NCSI_INTERNET_KEY
                )
            }
            Rc::Bkp => assert!(r.is_err() && !wrote),
            Rc::NoBkp => assert!(r.is_ok() && wrote && recs.is_empty()),
            Rc::Rb => assert!(r.is_err() && wrote && recs.len() == 1),
            Rc::Ref => assert!(r.is_err() && recs.len() == 1),
            Rc::NoOp => assert!(r.is_ok() && !wrote && recs.is_empty()),
        }
    }

    let all = H {
        cat: Some(den()),
        ad: Some(den()),
        res: Some(CmdOutput::failed(1, "")),
        reg: Some(den()),
        extras: false,
        prior: Some("stale"),
        ..H::ok()
    }
    .run()
    .await;
    assert_eq!(
        all.nc,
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
            capi2::NOT_CHECKED
        ]
    );
    assert_eq!(
        H {
            tcp: Some(den()),
            prior: Some("stale"),
            ..H::net(Net::Dns)
        }
        .run()
        .await
        .nc,
        [DNS_SERVERS_NOT_CHECKED]
    );
    let to = H {
        cat: None,
        cat_to: true,
        prior: Some("stale"),
        ..H::ok()
    }
    .run()
    .await;
    let exp_to = timed_out("reg.exe", Duration::from_secs(10));
    assert!(
        to.nc == [WINSOCK_NOT_CHECKED]
            && to
                .prog
                .iter()
                .filter_map(|p| p.log_message.as_deref())
                .filter(|m| m.ends_with(&exp_to))
                .count()
                == 1
    );
    assert!(
        H {
            prior: Some("stale"),
            ..H::ok()
        }
        .run()
        .await
        .nc
        .is_empty()
    );
    assert!(
        H {
            reg: Some(ok(i_px("p:3128"))),
            prior: Some("stale"),
            ..H::net(Net::Off)
        }
        .run()
        .await
        .nc
        .is_empty()
    );
}
