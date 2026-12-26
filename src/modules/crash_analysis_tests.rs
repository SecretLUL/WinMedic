use super::*;
use crate::modules::crash_timeline::ChangeKind;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::test_tmp::TempDir;

const JULY_C: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");
const JULY_U: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const JULY_S: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const JULY_P: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const OLDEST: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_system_oldest_event.bin");
const RP: &str = include_str!("../../tests/fixtures/console/powershell_restore_points.txt");
const WER: &str = include_str!("../../tests/fixtures/events/wer_bugcheck_1001.xml");
const KP41: &str = include_str!("../../tests/fixtures/events/kernel_power_41.xml");
const SYS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

fn pcfg(ac: u32, dc: u32) -> String {
    format!(
        "GUID des Energieschemas: 381b4222-f694-41f0-9685-ff5bb260df2e  (Ausbalanciert)\r\n\
         GUID-Alias: PROCTHROTTLEMAX\r\n\
         Index der aktuellen Wechselstromeinstellung: 0x{ac:08x}\r\n\
         Index der aktuellen Gleichstromeinstellung: 0x{dc:08x}\r\n"
    )
}
fn empty_ev(m: &MockCommandRunner) {
    m.add_response("wevtutil.exe", CmdOutput::ok(""));
    m.add_response("powercfg.exe", CmdOutput::ok(pcfg(100, 100)));
}
fn dec(b: &[u8]) -> String {
    decode_output_in(b, CodePage::Ansi)
}
fn tl_mock(crashes: String, log_start: &[u8]) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    for (p, b) in [
        ("EventID=19 and", JULY_U),
        ("EventID=7045", JULY_S),
        ("EventID=1033", JULY_P),
        ("/rd:false", log_start),
    ] {
        m.add_response(p, CmdOutput::ok(dec(b)));
    }
    m.add_response("EventID=41", CmdOutput::ok(crashes));
    m
}
async fn scan_in(dir: &Path, m: MockCommandRunner) -> (CrashAnalysisModule, Vec<Issue>) {
    let md =
        CrashAnalysisModule::with_runner_and_dump_dir(ModuleConfig::default(), Arc::new(m), dir);
    let i = md.scan(None).await.unwrap();
    (md, i)
}
fn find<'a>(is: &'a [Issue], id: &str) -> Option<&'a Issue> {
    is.iter().find(|i| i.id == id)
}
fn stops(i: &Issue) -> Vec<&str> {
    i.technical_details
        .lines()
        .filter(|l| l.starts_with("0x"))
        .map(|l| l.split(':').next().unwrap_or(l))
        .collect()
}
fn ev(prov: &str, id: u32, lvl: u8, ts: &str, data: &[(&str, &str)]) -> String {
    let d: String = data
        .iter()
        .map(|(n, v)| format!("<Data Name='{n}'>{v}</Data>"))
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{prov}'/><EventID>{id}</EventID><Level>{lvl}</Level><TimeCreated SystemTime='{ts}'/></System><EventData>{d}</EventData></Event>"
    )
}
fn d64(code: u32, extra: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x62];
    b[0..8].copy_from_slice(b"PAGEDU64");
    b[0x38..0x3C].copy_from_slice(&code.to_le_bytes());
    b[0x40..0x48].copy_from_slice(&0x1111111111111111u64.to_le_bytes());
    b.extend_from_slice(extra);
    b
}
fn wd(dir: &Path, name: &str, bytes: &[u8], days: u64) {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    if days > 0 {
        let t = std::time::SystemTime::now() - Duration::from_secs(days * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }
}

#[tokio::test]
async fn timeline_and_restore_points_fixtures() {
    let d = TempDir::new("ca_tl");
    let (fm, fi) = scan_in(d.path(), tl_mock(dec(JULY_C), OLDEST)).await;
    assert!(find(&fi, "crash_what_changed").unwrap().advice_only);
    let (_, ch, pt) = fm.what_changed(&DebugTrace::disabled()).await.unwrap();
    assert!(pt.is_none() && ch.iter().any(|c| c.kind == ChangeKind::Driver));

    let oct = dec(JULY_C)
        .replace("2026-07-26T20:02", "2026-10-09T14:02")
        .replace("2026-07-27T", "2026-10-10T");
    let ok = tl_mock(oct, OLDEST);
    ok.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RP));
    let (om, oi) = scan_in(d.path(), ok).await;
    assert!(find(&oi, "crash_what_changed").unwrap().advice_only);
    let seq = om
        .what_changed(&DebugTrace::disabled())
        .await
        .unwrap()
        .2
        .unwrap()
        .sequence;
    assert_eq!(seq, 253);
}

#[test]
fn dump_headers_and_event_fixtures() {
    let mut d32 = vec![0u8; 0x40];
    d32[0..8].copy_from_slice(b"PAGEDUMP");
    d32[0x28..0x2C].copy_from_slice(&0x1Au32.to_le_bytes());
    assert_eq!(
        parse_minidump_header(&d64(0x116, b""))
            .unwrap()
            .bugcheck_code,
        0x116
    );
    assert_eq!(parse_minidump_header(&d32).unwrap().bugcheck_code, 0x1A);
    assert!(parse_minidump_header(b"MDMP junk").is_none());

    assert_eq!(parse_crash_events(WER)[0].bugcheck_code, Some(0x9F));
    assert!(parse_crash_events(KP41).iter().all(|e| e.without_bugcheck));
    assert!(parse_crash_events(SYS).is_empty());
}

#[tokio::test]
async fn dump_utf16_memdiag_dedup_and_stale_cleanup() {
    let dir = TempDir::new("ca_d");
    let mods: Vec<u8> = ["amdkmdag.sys", "BEDaisy.sys"]
        .iter()
        .flat_map(|n| n.encode_utf16().chain([0]))
        .flat_map(u16::to_le_bytes)
        .collect();
    wd(dir.path(), "a.dmp", &d64(0x9F, &mods), 0);
    let m = MockCommandRunner::new();
    empty_ev(&m);
    let one = scan_in(dir.path(), m).await.1;
    assert!(one[0].advice_only && stops(&one[0]).len() == 1);

    let bc50 = ev(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        "2026-08-20T10:15:30Z",
        &[("param1", "0x00000050 (0x1)")],
    );
    for (pass, adv) in [(false, false), (true, true)] {
        let mm = MockCommandRunner::new();
        if pass {
            let e = memory_test_event(1101, "2026-09-20T06:12:03Z");
            mm.add_response("MemoryDiagnostics", CmdOutput::ok(e));
        }
        mm.add_response("wevtutil.exe", CmdOutput::ok(bc50.clone()));
        let got = scan_in(dir.path(), mm).await.1;
        assert_eq!(
            find(&got, "crash_memory_bugcheck").unwrap().advice_only,
            adv
        );
    }

    // Dedup WER + named dump -> 1 stop.
    let nd = TempDir::new("ca_nd");
    wd(nd.path(), "072726-7843-01.dmp", &d64(0x9F, b""), 0);
    let nm = MockCommandRunner::new();
    nm.add_response("wevtutil.exe", CmdOutput::ok(WER));
    let ni = scan_in(nd.path(), nm).await.1;
    assert_eq!(stops(find(&ni, "crash_bugcheck_history").unwrap()).len(), 1);

    // Real temp PowerShell cleanup deletes only >30d dumps.
    let sd = TempDir::new("ca_real");
    wd(sd.path(), "old.dmp", &d64(0xD1, b""), 40);
    wd(sd.path(), "fresh.dmp", &d64(0xD1, b""), 0);
    let md = CrashAnalysisModule::with_runner_and_dump_dir(
        ModuleConfig::default(),
        Arc::new(MockCommandRunner::new()),
        sd.path(),
    );
    let scr = ps_json_script(&md.delete_stale_dumps_script());
    let out = crate::utils::cmd::run_powershell(&scr, Duration::from_secs(60))
        .await
        .unwrap();
    let res = parse_ps_json::<DumpCleanupResult>(&out.stdout);
    assert!(
        out.success
            && res
                == Ok(DumpCleanupResult {
                    deleted: 1,
                    left: 0
                })
    );
    assert!(sd.join("fresh.dmp").exists() && !sd.join("old.dmp").exists());
}

#[tokio::test]
async fn not_checked_memdiag_fix_and_throttle() {
    let dir = TempDir::new("ca_nc");
    for (pat, want) in [
        ("EventID=4101", GPU_TDR_NOT_CHECKED),
        ("EventID=37", CPU_THROTTLE_NOT_CHECKED),
        ("powercfg.exe", CPU_POWER_LIMIT_NOT_CHECKED),
    ] {
        let m = MockCommandRunner::new();
        m.add_response(pat, CmdOutput::failed(5, "d"));
        empty_ev(&m);
        let (me, is) = scan_in(dir.path(), m).await;
        assert!(is.is_empty() && me.not_checked() == [want]);
    }

    let bm = MockCommandRunner::new();
    bm.add_response("bcdedit.exe", CmdOutput::ok(""));
    let bmod = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(bm.clone()));
    assert!(bmod.fix("crash_memory_bugcheck", None).await.is_ok());
    assert_eq!(bm.executed(), ["bcdedit.exe /bootsequence {memdiag}"]);
    assert!(bmod.fix("crash_bugcheck_history", None).await.is_err());

    assert_eq!(
        parse_proc_throttle_max(&pcfg(80, 50)).unwrap().ac_percent,
        80
    );
    assert_eq!(parse_proc_throttle_max(&pcfg(101, 100)), None);
    let ok = MockCommandRunner::new();
    ok.add_response("/query SCHEME_CURRENT", CmdOutput::ok(pcfg(80, 60)));
    ok.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    ok.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    let after = CmdOutput::ok(pcfg(100, 60));
    ok.add_response_after("/setactive SCHEME_CURRENT", "/query SCHEME_CURRENT", after);
    CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(ok.clone()))
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap();
    assert!(
        ok.executed()
            .iter()
            .any(|c| c.contains("PROCTHROTTLEMAX 100"))
    );
}
