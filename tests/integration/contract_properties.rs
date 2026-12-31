//! Cross-module contract tests (no host OS side effects).

use crate::common::TempWorkspace;
use chrono::{DateTime, TimeDelta};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

use winmedic::engine::issue::{RepairPhase, RiskScore, Severity};
use winmedic::modules::offline::{OFFLINE_WINLOGON_USERINIT_ID, OfflineModule, OfflineTarget};
use winmedic::modules::power_battery::{
    KERNEL_POWER_PROVIDER, MIN_WAKE_LOOP_EVENTS, MODERN_STANDBY_WAKE_LOOP_ID,
    POWER_TROUBLESHOOTER_PROVIDER, modern_standby_wake_loop_finding, pair_modern_standby_sessions,
    parse_power_troubleshooter_events,
};
use winmedic::modules::storage_vss::{
    ShadowMaxSpace, ShadowStorageInfo, VssParseOutcome, evaluate_vss_shadow_storage,
    parse_vssadmin_shadowstorage, recommended_resize_percent,
};
use winmedic::modules::tweaks::{self, TweaksModule};
use winmedic::modules::whea_logger::parse_whea_output;
use winmedic::modules::windows_rules::winlogon::{self as shared_winlogon, WinlogonTarget};
use winmedic::modules::{DiagnosticModule, ModuleConfig};
use winmedic::utils::cmd::{CmdOutput, CommandRunner};
use winmedic::utils::decode::{CodePage, LineDecoder, decode_output_in};
use winmedic::utils::event_xml::EventRecord;
use winmedic::utils::registry::InMemoryRegistryStore;
use winmedic::utils::system_info::DRIVE_FIXED;

fn encode_utf16le(text: &str, bom: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(text.len() * 2 + 2);
    if bom {
        b.extend_from_slice(&[0xFF, 0xFE]);
    }
    for u in text.encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

fn decode_chunked(bytes: &[u8], step: usize, page: CodePage) -> Vec<String> {
    let mut dec = LineDecoder::with_code_page(page);
    let mut out = Vec::new();
    for chunk in bytes.chunks(step) {
        out.extend(dec.push(chunk));
    }
    out.extend(dec.finish());
    out
}

#[test]
fn contract_decode_roundtrips_utf16le_and_utf8() {
    for text in [
        "상불\u{530A}\u{650D}\u{010A}\u{010D}\u{0A05}\u{0D0A}\r\nПроверка 85%\r\n",
        "äöüß αβγ \u{1F600}\u{20000}\n找到验证完成 50%\n",
    ] {
        let want: Vec<String> = text.lines().map(str::to_string).collect();
        let (p, p_nobom) = (encode_utf16le(text, true), encode_utf16le(text, false));
        assert_eq!(decode_output_in(&p, CodePage::Oem), text);
        assert_eq!(decode_chunked(&p, 1, CodePage::Oem), want);
        assert_eq!(decode_chunked(&p_nobom, 1, CodePage::Oem), want);
        let mut utf8 = vec![0xEF, 0xBB, 0xBF];
        utf8.extend_from_slice(text.as_bytes());
        assert_eq!(decode_output_in(&utf8, CodePage::Ansi), text);
        assert_eq!(decode_chunked(&utf8, 1, CodePage::Ansi), want);
        assert_eq!(decode_output_in(text.as_bytes(), CodePage::Ansi), text);
    }
}

#[test]
fn contract_whea_empty_data_tags_match_missing() {
    let xml = |tag: &str| {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
             <System><Provider Name='Microsoft-Windows-WHEA-Logger'/><EventID>17</EventID>\
             <Level>3</Level><TimeCreated SystemTime='2026-12-20T12:00:00Z'/></System>\
             <EventData>{tag}<Data Name='PhysicalAddress'>0x1a2b</Data>\
             <Data Name='VendorID'>0x8086</Data><Data Name='DeviceID'>0x1234</Data></EventData></Event>"
        )
    };
    let sem = |tag: &str| {
        let r = &parse_whea_output(&xml(tag))[0];
        (
            r.event_id,
            r.mci_addr.clone(),
            r.primary_device_name.clone(),
        )
    };
    let base = sem("");
    for empty in [
        "<Data Name='MciAddr'></Data>",
        "<Data Name='MciAddr'/>",
        "<Data Name='MciAddr'> \t\n </Data>",
    ] {
        assert_eq!(sem(empty), base);
    }
    let rec = &parse_whea_output(&xml("<Data Name='MciAddr'/>"))[0];
    assert_eq!(rec.mci_addr.as_deref(), Some("0x1a2b"));
    assert_eq!(
        rec.primary_device_name.as_deref(),
        Some(r"PCI\VEN_8086&DEV_1234")
    );
}

#[test]
fn contract_storage_vss_boundaries_never_discard_or_panic() {
    let block = |pct: &str| {
        format!(
            "Shadow Copy Storage association\r\n\
             For volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
             Shadow Copy Storage volume: (C:)\\\\?\\Volume{{11111111-2222-3333-4444-555555555555}}\\\r\n\
             Used Shadow Copy Storage space: 1,25 GB ({pct}%)\r\n\
             Allocated Shadow Copy Storage space: 2,50 GB ({pct}%)\r\n\
             Maximum Shadow Copy Storage space: 47,60 GB ({pct}%)\r\n"
        )
    };
    for (pct, exp) in [
        ("0", Some(0)),
        ("100", Some(100)),
        ("101", None),
        ("18446744073709551616", None),
    ] {
        let VssParseOutcome::Found(e) = parse_vssadmin_shadowstorage(&block(pct)) else {
            panic!("discarded pct={pct}");
        };
        assert_eq!((e[0].used_percent, e[0].allocated_percent), (exp, exp));
    }
    for space in [
        ShadowMaxSpace::Bounded {
            bytes: 0,
            percent: Some(1),
        },
        ShadowMaxSpace::Bounded {
            bytes: u64::MAX,
            percent: Some(1),
        },
    ] {
        if let Some(t) = recommended_resize_percent(space, Some(u64::MAX)) {
            assert!(matches!(t, 5 | 10 | 15 | 20));
        }
        let info = ShadowStorageInfo {
            for_volume: "C:".into(),
            for_drive: Some("C:".into()),
            storage_volume: "C:".into(),
            storage_drive: Some("C:".into()),
            used_bytes: 0,
            used_percent: None,
            allocated_bytes: 0,
            allocated_percent: None,
            max_space: space,
        };
        let _ = evaluate_vss_shadow_storage("storage", "C:", &info, Some(u64::MAX), &[]);
    }
}

#[test]
fn contract_power_battery_wake_loop_count_bounded() {
    let base = DateTime::parse_from_rfc3339("2026-12-20T08:00:00Z")
        .unwrap()
        .to_utc();
    let (mut kp, mut pt) = (Vec::new(), Vec::new());
    for i in 0..MIN_WAKE_LOOP_EVENTS + 4 {
        let e = base + TimeDelta::seconds((i as i64) * 30);
        let x = e + TimeDelta::seconds(15);
        kp.push(EventRecord {
            provider: KERNEL_POWER_PROVIDER.into(),
            event_id: 506,
            level: Some(4),
            time_created: Some(e.to_rfc3339()),
            data: vec![],
            ..Default::default()
        });
        kp.push(EventRecord {
            provider: KERNEL_POWER_PROVIDER.into(),
            event_id: 507,
            level: Some(4),
            time_created: Some(x.to_rfc3339()),
            data: vec![("Reason".into(), "50".into())],
            ..Default::default()
        });
        pt.push(EventRecord {
            provider: POWER_TROUBLESHOOTER_PROVIDER.into(),
            event_id: 1,
            level: Some(4),
            time_created: Some(x.to_rfc3339()),
            data: vec![
                ("SleepTime".into(), e.to_rfc3339()),
                ("WakeTime".into(), x.to_rfc3339()),
                ("WakeSourceType".into(), "6".into()),
            ],
            ..Default::default()
        });
    }
    let issue = modern_standby_wake_loop_finding(
        "power_battery",
        &pair_modern_standby_sessions(&kp),
        &parse_power_troubleshooter_events(&pt),
    )
    .unwrap();
    assert_eq!(issue.id, MODERN_STANDBY_WAKE_LOOP_ID);
    assert_eq!(issue.severity, Severity::Warning);
    assert!(issue.advice_only);
    let open = issue.title.rfind('(').unwrap();
    let count: usize = issue.title[open + 1..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap();
    assert_eq!(count, MIN_WAKE_LOOP_EVENTS + 4);
}

struct WinlogonRunner(Option<String>);
#[async_trait::async_trait]
impl CommandRunner for WinlogonRunner {
    async fn run(
        &self,
        program: &str,
        args: &[&str],
        _t: Duration,
    ) -> Result<CmdOutput, winmedic::utils::error::OpError> {
        if !program.eq_ignore_ascii_case("reg.exe") {
            return Ok(CmdOutput::ok(""));
        }
        match args {
            ["load", ..] | ["unload", ..] => Ok(CmdOutput::ok("ok\r\n")),
            ["query", key, "/v", v, ..]
                if v.eq_ignore_ascii_case("Userinit")
                    && key.to_ascii_lowercase().ends_with(r"\winlogon") =>
            {
                match &self.0 {
                    Some(raw) => {
                        let printed = key
                            .strip_prefix("HKLM\\")
                            .or_else(|| key.strip_prefix("hklm\\"))
                            .map_or_else(
                                || (*key).to_string(),
                                |r| format!(r"HKEY_LOCAL_MACHINE\{r}"),
                            );
                        Ok(CmdOutput::ok(format!(
                            "\r\n{printed}\r\n    Userinit    REG_SZ    {raw}\r\n"
                        )))
                    }
                    None => Ok(CmdOutput::with_output(1, "", "not found\r\n")),
                }
            }
            ["query", ..] => Ok(CmdOutput::with_output(1, "", "not found\r\n")),
            _ => Ok(CmdOutput::ok("")),
        }
    }
    async fn run_streaming(
        &self,
        p: &str,
        a: &[&str],
        _: Option<Sender<String>>,
        t: Duration,
    ) -> Result<CmdOutput, winmedic::utils::error::OpError> {
        self.run(p, a, t).await
    }
}

#[tokio::test]
async fn contract_winlogon_userinit_online_offline_parity() {
    let cases = [
        (None, true),
        (Some(""), true),
        (Some(r"C:\evil\malware.exe,"), true),
        (Some(r"C:\Windows\system32\userinit.exe;C:\evil.exe"), true),
        (Some(r"C:\Windows\system32\userinit.exe,"), false),
        (Some(r"%SystemRoot%\system32\userinit.exe,"), false),
    ];
    let ws = TempWorkspace::new("winlogon_userinit_parity");
    let (hosts, pol, backups) = (
        ws.create_file("hosts", b"127.0.0.1 localhost\r\n"),
        ws.path().join("Registry.pol"),
        ws.create_dir("backups"),
    );
    let offline_win = ws.create_dir(r"OfflineImage\Windows");
    ws.create_file(r"OfflineImage\Windows\System32\config\SYSTEM", b"regf");
    ws.create_file(r"OfflineImage\Windows\System32\config\SOFTWARE", b"regf");
    let offline_root = ws.path().join("OfflineImage");
    let win_root = Path::new(r"C:\Windows");

    for (raw_val, flagged) in cases {
        if let Some(raw) = raw_val {
            let on = tweaks::file_assoc_logon::is_valid_winlogon_userinit(raw, win_root);
            assert_eq!(on, !flagged, "{raw}");
            assert_eq!(
                winmedic::modules::offline::is_valid_winlogon_userinit(raw),
                on
            );
            assert_eq!(
                shared_winlogon::is_valid_winlogon_userinit(raw, WinlogonTarget::Offline),
                on
            );
        }
        let runner: Arc<dyn CommandRunner> = Arc::new(WinlogonRunner(raw_val.map(str::to_string)));
        let store = InMemoryRegistryStore::new();
        if let Some(v) = raw_val {
            store.insert_sz(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "Userinit",
                v,
            );
        }
        let on_i = TweaksModule::with_paths(
            ModuleConfig::default(),
            Arc::clone(&runner),
            hosts.clone(),
            pol.clone(),
            backups.clone(),
        )
        .with_registry(Arc::new(store))
        .with_windows_root(PathBuf::from(win_root))
        .with_drive_type(Arc::new(|_| DRIVE_FIXED))
        .with_ram(Arc::new(|| 16 * 1024 * 1024 * 1024))
        .with_cpu_count(Arc::new(|| 8))
        .scan(None)
        .await
        .unwrap();
        let on = on_i
            .iter()
            .find(|i| i.id == tweaks::file_assoc_logon::WINLOGON_USERINIT_ID);
        let off_i = OfflineModule::with_runner(
            OfflineTarget::from_parts(
                offline_win.clone(),
                offline_root.clone(),
                offline_root.clone(),
            ),
            runner,
            CancellationToken::new(),
        )
        .with_backup_dir(backups.clone())
        .with_sfc_log_dir(ws.path().join("sfc_logs"))
        .scan(None)
        .await
        .unwrap();
        let off = off_i.iter().find(|i| i.id == OFFLINE_WINLOGON_USERINIT_ID);
        assert_eq!((on.is_some(), off.is_some()), (flagged, flagged));
        if let (Some(on), Some(off)) = (on, off) {
            assert_eq!(on.severity, Severity::Critical);
            assert_eq!(off.severity, Severity::Critical);
            assert_eq!(on.risk_score, RiskScore::High);
            assert_eq!(off.risk_score, RiskScore::High);
            assert!(!on.is_selected && !off.is_selected);
            assert_eq!(
                on.effective_repair_phase(),
                RepairPhase::PoliciesAndServices
            );
            assert_eq!(
                off.effective_repair_phase(),
                RepairPhase::PoliciesAndServices
            );
        }
    }
}
