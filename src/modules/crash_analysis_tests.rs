use super::*;
use crate::modules::crash_timeline::ChangeKind;
use crate::modules::event_log::test_support::memory_test_event;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::decode::{CodePage, decode_output_in};
use crate::utils::test_tmp::TempDir;

const JULY_CRASHES: &[u8] = include_bytes!("../../tests/fixtures/events/wevtutil_crashes_july.bin");
const JULY_UPDATES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_wu_installed_19_de.bin");
const JULY_SERVICES: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_service_installed_7045.bin");
const JULY_PROGRAMS: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_msi_installed_1033.bin");
const OLDEST_EVENT: &[u8] =
    include_bytes!("../../tests/fixtures/events/wevtutil_system_oldest_event.bin");
const RESTORE_POINTS: &str =
    include_str!("../../tests/fixtures/console/powershell_restore_points.txt");
const WER_BUGCHECK: &str = include_str!("../../tests/fixtures/events/wer_bugcheck_1001.xml");
const KERNEL_POWER_41: &str = include_str!("../../tests/fixtures/events/kernel_power_41.xml");
const SYSTEM_ERRORS: &str = include_str!("../../tests/fixtures/events/system_errors.xml");

fn pcfg(ac: &str, dc: &str) -> String {
    format!(
        "GUID des Energieschemas: 381b4222-f694-41f0-9685-ff5bb260df2e  (Ausbalanciert)\r\n\
         GUID-Alias: PROCTHROTTLEMAX\r\n\
         Minimum der möglichen Einstellung: 0x00000000\r\n\
         Maximum der möglichen Einstellung: 0x00000064\r\n\
         Schrittweise Erhöhung der möglichen Einstellungen: 0x00000001\r\n\
         Einheiten der möglichen Einstellungen: %\r\n\
         Index der aktuellen Wechselstromeinstellung: {ac}\r\n\
         Index der aktuellen Gleichstromeinstellung: {dc}\r\n"
    )
}
fn pcfg_de(ac: u32, dc: u32) -> String {
    pcfg(&format!("0x{ac:08x}"), &format!("0x{dc:08x}"))
}
fn empty_ev(m: &MockCommandRunner) {
    m.add_response("wevtutil.exe", CmdOutput::ok(""));
    m.add_response("powercfg.exe", CmdOutput::ok(pcfg_de(100, 100)));
}
fn dec_ansi(b: &[u8]) -> String {
    decode_output_in(b, CodePage::Ansi)
}
fn tl_mock(crashes: String, log_start: &[u8]) -> MockCommandRunner {
    let m = MockCommandRunner::new();
    for (p, b) in [
        ("EventID=19 and", JULY_UPDATES),
        ("EventID=7045", JULY_SERVICES),
        ("EventID=1033", JULY_PROGRAMS),
        ("/rd:false", log_start),
    ] {
        m.add_response(p, CmdOutput::ok(dec_ansi(b)));
    }
    m.add_response("EventID=41", CmdOutput::ok(crashes));
    m
}
fn october() -> MockCommandRunner {
    let c = dec_ansi(JULY_CRASHES)
        .replace("2026-07-26T20:02", "2026-10-09T14:02")
        .replace("2026-07-27T", "2026-10-10T");
    tl_mock(c, OLDEST_EVENT)
}
fn mod_in(dir: &Path, m: MockCommandRunner) -> CrashAnalysisModule {
    CrashAnalysisModule::with_runner_and_dump_dir(ModuleConfig::default(), Arc::new(m), dir)
}
async fn scan_in(dir: &Path, m: MockCommandRunner) -> (CrashAnalysisModule, Vec<Issue>) {
    let module = mod_in(dir, m);
    let issues = module.scan(None).await.unwrap();
    (module, issues)
}
async fn scan_dumps(dir: &Path) -> Vec<Issue> {
    let m = MockCommandRunner::new();
    empty_ev(&m);
    scan_in(dir, m).await.1
}
fn find<'a>(issues: &'a [Issue], id: &str) -> Option<&'a Issue> {
    issues.iter().find(|i| i.id == id)
}
fn stops(i: &Issue) -> Vec<&str> {
    i.technical_details
        .lines()
        .filter(|l| l.starts_with("0x"))
        .map(|l| l.split(':').next().unwrap_or(l))
        .collect()
}
fn dfiles(i: &Issue) -> Option<&str> {
    i.technical_details
        .lines()
        .find_map(|l| l.strip_prefix("Dump files: "))
}
fn has_tok(t: &str, n: &str) -> bool {
    t.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.eq_ignore_ascii_case(n))
}
fn timed(prov: &str, id: u32, lvl: u8, ts: &str, data: &[(&str, &str)]) -> String {
    let d: String = data
        .iter()
        .map(|(n, v)| {
            if n.is_empty() {
                format!("<Data>{v}</Data>")
            } else {
                format!("<Data Name='{n}'>{v}</Data>")
            }
        })
        .collect();
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{prov}'/><EventID>{id}</EventID><Level>{lvl}</Level><TimeCreated SystemTime='{ts}'/></System><EventData>{d}</EventData></Event>"
    )
}
fn ev(prov: &str, id: u32, data: &[(&str, &str)]) -> String {
    timed(prov, id, 2, "2026-08-20T10:15:30.0000000Z", data)
}
fn dump64(code: u32, extra: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x62];
    b[0..8].copy_from_slice(b"PAGEDU64");
    b[0x38..0x3C].copy_from_slice(&code.to_le_bytes());
    b[0x40..0x48].copy_from_slice(&0x1111111111111111u64.to_le_bytes());
    b[0x58..0x60].copy_from_slice(&0x4444444444444444u64.to_le_bytes());
    b.extend_from_slice(extra);
    b
}
fn wdump(dir: &Path, name: &str, bytes: &[u8], days: u64) {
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
fn mem_dmp_ev(at: DateTime<Utc>) -> String {
    WER_BUGCHECK
        .replace(
            r"C:\WINDOWS\Minidump\072726-7843-01.dmp",
            r"C:\WINDOWS\MEMORY.DMP",
        )
        .replace(
            "2026-07-27T19:36:21.1903531Z",
            &at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        )
}

#[tokio::test]
async fn timeline_changes_short_log_and_restore_points() {
    let dir = TempDir::new("dmp_tl");
    let (fm, fi) = scan_in(dir.path(), tl_mock(dec_ansi(JULY_CRASHES), OLDEST_EVENT)).await;
    assert!(find(&fi, "crash_what_changed").unwrap().advice_only);
    let (_, ch, pt) = fm.what_changed(&DebugTrace::disabled()).await.unwrap();
    assert!(
        pt.is_none()
            && ch
                .iter()
                .any(|c| c.kind == ChangeKind::Driver && c.what.starts_with("BEDaisy ("))
    );
    assert!(
        !ch.iter()
            .any(|c| has_tok(&c.what, "KB2267602") || has_tok(&c.what, "MagicianSataModeReader"))
    );

    // Short log only reports updates (cannot prove drivers are new).
    let (sm, _) = scan_in(dir.path(), tl_mock(dec_ansi(JULY_CRASHES), JULY_CRASHES)).await;
    let sc = sm.what_changed(&DebugTrace::disabled()).await.unwrap().1;
    assert!(!sc.is_empty() && sc.iter().all(|c| c.kind == ChangeKind::Update));

    let okm = october();
    okm.add_response("Get-ComputerRestorePoint", CmdOutput::ok(RESTORE_POINTS));
    let (om, oi) = scan_in(dir.path(), okm).await;
    assert!(find(&oi, "crash_what_changed").unwrap().advice_only);
    let (_, oc, op) = om.what_changed(&DebugTrace::disabled()).await.unwrap();
    assert!(oc.is_empty() && op.unwrap().sequence == 253);

    let denied = october();
    denied.add_response(
        "Get-ComputerRestorePoint",
        CmdOutput::with_output(1, RESTORE_POINTS, "denied"),
    );
    for m in [denied, october()] {
        assert!(find(&scan_in(dir.path(), m).await.1, "crash_what_changed").is_none());
    }
    let empty = MockCommandRunner::new();
    empty_ev(&empty);
    assert!(find(&scan_in(dir.path(), empty).await.1, "crash_what_changed").is_none());
}

#[test]
fn dump_headers_and_crash_event_parsers() {
    let mut d32 = vec![0u8; 0x40];
    d32[0..8].copy_from_slice(b"PAGEDUMP");
    d32[0x28..0x2C].copy_from_slice(&0x1Au32.to_le_bytes());
    d32[0x2C..0x30].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    for (b, want) in [
        (
            dump64(0x116, b""),
            Some((0x116, 0x1111111111111111, 0x4444444444444444)),
        ),
        (d32, Some((0x1A, 0xDEADBEEF, 0))),
        (b"MDMP junk".to_vec(), None),
        (vec![], None),
    ] {
        assert_eq!(
            parse_minidump_header(&b).map(|i| (
                i.bugcheck_code,
                i.bugcheck_params[0],
                i.bugcheck_params[3]
            )),
            want
        );
    }
    let dir = TempDir::new("dmp_hdr");
    wdump(
        dir.path(),
        "big.dmp",
        &dump64(0x116, &vec![0xAB; 3 * 1024 * 1024]),
        0,
    );
    assert_eq!(
        read_dump_header(&dir.join("big.dmp")).unwrap().len() as u64,
        DUMP_HEADER_BYTES
    );
    assert!(read_dump_header(&dir.join("missing.dmp")).is_err());

    assert!(BUGCHECK_PROVIDERS.contains(&"Microsoft-Windows-WER-SystemErrorReporting"));
    let leg = ev("BugCheck", 1001, &[("param1", "0x000000d1 (0x0, 0x2)")]);
    let kp159 = ev(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]);
    for (xml, len, id, code, dump, no_bc) in [
        (
            WER_BUGCHECK,
            1,
            1001,
            Some(0x9F),
            Some("072726-7843-01.dmp"),
            false,
        ),
        (leg.as_str(), 1, 1001, Some(0xD1), None, false),
        (KERNEL_POWER_41, 2, 41, None, None, true),
        (kp159.as_str(), 1, 41, Some(0x9F), None, false),
        (SYSTEM_ERRORS, 0, 0, None, None, false),
    ] {
        let es = parse_crash_events(xml);
        assert_eq!(es.len(), len);
        for e in es {
            assert_eq!(
                (
                    e.event_id,
                    e.bugcheck_code,
                    e.without_bugcheck,
                    e.dump_file.as_deref()
                ),
                (id, code, no_bc, dump)
            );
        }
    }
}

#[tokio::test]
async fn dump_classification_memory_lifecycle_and_dedup() {
    let dir = TempDir::new("dmp_mods");
    let mods: Vec<u8> = ["amdkmdag.sys", "dxgkrnl.sys", "BEDaisy.sys"]
        .iter()
        .flat_map(|n| n.encode_utf16().chain([0]))
        .flat_map(u16::to_le_bytes)
        .collect();
    wdump(dir.path(), "a.dmp", &dump64(0x9F, &mods), 0);
    let one = scan_dumps(dir.path()).await;
    assert!(one[0].advice_only && stops(&one[0]) == ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]);
    assert!(!has_tok(&one[0].technical_details, "amdkmdag"));
    wdump(
        dir.path(),
        "b.dmp",
        &dump64(0x9F, b"\x00nvlddmkm.sys\x00"),
        0,
    );
    let two = scan_dumps(dir.path()).await;
    let h = find(&two, "crash_bugcheck_history").unwrap();
    assert!(
        stops(h) == ["0x0000009F x2 (DRIVER_POWER_STATE_FAILURE)"]
            && dfiles(h) == Some("a.dmp, b.dmp")
    );

    for (code, id, sev) in [
        (0x77, "crash_bugcheck_history", Severity::Warning),
        (0x7F, "crash_memory_bugcheck", Severity::Critical),
        (0x13A, "crash_memory_bugcheck", Severity::Critical),
        (0xEA, "crash_video_tdr", Severity::Critical),
        (0x116, "crash_video_tdr", Severity::Critical),
    ] {
        let d = TempDir::new(&format!("cat_{code:x}"));
        wdump(d.path(), "s.dmp", &dump64(code, b""), 0);
        let i = &scan_dumps(d.path()).await[0];
        assert_eq!((i.id.as_str(), i.severity), (id, sev));
    }

    // Memory bugcheck offers reboot repair until a later Memory Diagnostic passes.
    let bc50 = ev(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        &[("param1", "0x00000050 (0x1)")],
    );
    let m1 = MockCommandRunner::new();
    m1.add_response("wevtutil.exe", CmdOutput::ok(bc50.clone()));
    let i1 = find(&scan_in(dir.path(), m1).await.1, "crash_memory_bugcheck")
        .unwrap()
        .clone();
    assert!(i1.requires_reboot && !i1.is_selected && !i1.advice_only);
    let m2 = MockCommandRunner::new();
    m2.add_response(
        "MemoryDiagnostics",
        CmdOutput::ok(memory_test_event(1101, "2026-09-20T06:12:03.0000000Z")),
    );
    m2.add_response("wevtutil.exe", CmdOutput::ok(bc50));
    let i2 = find(&scan_in(dir.path(), m2).await.1, "crash_memory_bugcheck")
        .unwrap()
        .clone();
    assert!(i2.advice_only && !i2.will_repair() && !i2.requires_reboot);

    // Unexpected shutdown counts only zero-bugcheck KP41 events.
    let single = ev(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "0")]);
    let july = dec_ansi(JULY_CRASHES);
    let both = format!("{KERNEL_POWER_41}{WER_BUGCHECK}");
    for (tag, old, xml, count) in [
        ("s", false, single.as_str(), 1),
        ("j", true, july.as_str(), 1),
        ("b", false, both.as_str(), 2),
    ] {
        let d = TempDir::new(&format!("kp_{tag}"));
        if old {
            wdump(d.path(), "o.dmp", &dump64(0x9F, b""), 3);
        }
        let m = MockCommandRunner::new();
        m.add_response("wevtutil.exe", CmdOutput::ok(xml));
        let kp = find(&scan_in(d.path(), m).await.1, "crash_unexpected_shutdown")
            .unwrap()
            .clone();
        assert!(kp.advice_only && kp.title.starts_with(&format!("{count} ")));
    }

    // Dedup: KP41(159)+1001, WER+named dump, and MEMORY.DMP same/other-day/other-code.
    let kp159 = ev(KERNEL_POWER_PROVIDER, 41, &[("BugcheckCode", "159")]);
    let wer9f = ev(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        &[("param1", "0x0000009f (0x3)")],
    );
    let kp_dir = TempDir::new("kp41_dedup");
    let dm = MockCommandRunner::new();
    dm.add_response("wevtutil.exe", CmdOutput::ok(format!("{wer9f}{kp159}")));
    assert_eq!(
        stops(
            find(
                &scan_in(kp_dir.path(), dm).await.1,
                "crash_bugcheck_history"
            )
            .unwrap()
        ),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );

    let nd = TempDir::new("dmp_nd");
    wdump(nd.path(), "072726-7843-01.dmp", &dump64(0x9F, b""), 0);
    let nm = MockCommandRunner::new();
    nm.add_response("wevtutil.exe", CmdOutput::ok(WER_BUGCHECK));
    assert_eq!(
        stops(find(&scan_in(nd.path(), nm).await.1, "crash_bugcheck_history").unwrap()),
        ["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"]
    );

    let now = Utc::now();
    for (tag, code, at, want) in [
        (
            "same",
            0x9F,
            now - chrono::TimeDelta::minutes(2),
            &["0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)"][..],
        ),
        (
            "day",
            0x9F,
            now - chrono::TimeDelta::days(3),
            &["0x0000009F x2 (DRIVER_POWER_STATE_FAILURE)"][..],
        ),
        (
            "code",
            0xD1,
            now,
            &[
                "0x0000009F x1 (DRIVER_POWER_STATE_FAILURE)",
                "0x000000D1 x1 (DRIVER_IRQL_NOT_LESS_OR_EQUAL)",
            ][..],
        ),
    ] {
        let d = TempDir::new(&format!("md_{tag}"));
        wdump(d.path(), "111226-9000-01.dmp", &dump64(code, b""), 0);
        let mm = MockCommandRunner::new();
        mm.add_response("wevtutil.exe", CmdOutput::ok(mem_dmp_ev(at)));
        assert_eq!(
            stops(find(&scan_in(d.path(), mm).await.1, "crash_bugcheck_history").unwrap()),
            want,
            "{tag}"
        );
    }
}

#[tokio::test]
async fn not_checked_stale_dumps_and_fix_contracts() {
    let dir = TempDir::new("dmp_misc");
    let clean = MockCommandRunner::new();
    empty_ev(&clean);
    let cm = mod_in(dir.path(), clean);
    cm.not_checked.push("stale");
    assert!(cm.scan(None).await.unwrap().is_empty() && cm.not_checked().is_empty());

    for (pat, code, want) in [
        (
            "Application Error",
            5,
            &[
                EXPLORER_NOT_CHECKED,
                crate::modules::audio_health::APO_NOT_CHECKED,
            ][..],
        ),
        ("EventID=4101", 5, &[GPU_TDR_NOT_CHECKED]),
        ("EventID=37", 5, &[CPU_THROTTLE_NOT_CHECKED]),
        ("powercfg.exe", 1, &[CPU_POWER_LIMIT_NOT_CHECKED]),
    ] {
        let m = MockCommandRunner::new();
        m.add_response(pat, CmdOutput::failed(code, "denied"));
        empty_ev(&m);
        let (me, issues) = scan_in(dir.path(), m).await;
        assert!(issues.is_empty() && me.not_checked() == want, "{pat}");
    }

    let sd = TempDir::new("dmp_stale");
    for i in 0..6 {
        wdump(sd.path(), &format!("d{i}.dmp"), &dump64(0xD1, b""), 40);
    }
    wdump(sd.path(), "fresh.dmp", &dump64(0xD1, b""), 0);
    let issues = scan_dumps(sd.path()).await;
    assert!(find(&issues, "crash_stale_dumps").unwrap().deletes_files);
    assert_eq!(
        dfiles(find(&issues, "crash_bugcheck_history").unwrap()),
        Some("fresh.dmp")
    );

    let fm = MockCommandRunner::new();
    fm.add_response("Remove-Item", CmdOutput::ok(r#"{"deleted":7,"left":0}"#));
    let fmod = mod_in(sd.path(), fm.clone());
    let script = ps_json_script(&fmod.delete_stale_dumps_script());
    fmod.fix("crash_stale_dumps", None).await.unwrap();
    assert!(
        fm.executed()[0].ends_with(&script)
            && script.contains("-ErrorAction Stop")
            && !has_tok(&script, "CrashDumps")
    );
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
    for out in [
        CmdOutput::ok(r#"{"deleted":5,"left":2}"#),
        CmdOutput::ok("not json"),
        CmdOutput::with_output(1, "", "denied"),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("Remove-Item", out);
        assert!(
            mod_in(&std::env::temp_dir().join("no_dmp"), m)
                .fix("crash_stale_dumps", None)
                .await
                .is_err()
        );
    }

    let bm = MockCommandRunner::new();
    bm.add_response("bcdedit.exe", CmdOutput::ok(""));
    let bmod = CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(bm.clone()));
    assert!(bmod.fix("crash_memory_bugcheck", None).await.is_ok());
    assert_eq!(bm.executed(), ["bcdedit.exe /bootsequence {memdiag}"]);
    for id in [
        "crash_unexpected_shutdown",
        "crash_bugcheck_history",
        "crash_video_tdr",
        "crash_gpu_tdr_resets",
        "crash_cpu_firmware_throttling",
        "bad",
    ] {
        assert!(bmod.fix(id, None).await.is_err(), "{id}");
    }
}

#[tokio::test]
async fn stale_dump_script_deletes_only_old_dumps() {
    let dir = TempDir::new("dmp_real");
    wdump(dir.path(), "old.dmp", &dump64(0xD1, b""), 40);
    wdump(dir.path(), "fresh.dmp", &dump64(0xD1, b""), 0);
    let script =
        ps_json_script(&mod_in(dir.path(), MockCommandRunner::new()).delete_stale_dumps_script());
    let out = crate::utils::cmd::run_powershell(&script, Duration::from_secs(60))
        .await
        .unwrap();
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(
        out.success
            && parse_ps_json::<DumpCleanupResult>(&out.stdout)
                == Ok(DumpCleanupResult {
                    deleted: 1,
                    left: 0
                })
            && left == ["fresh.dmp"]
    );
}

#[tokio::test]
async fn gpu_tdr_cpu_37_and_powercfg_throttle_contracts() {
    let dir = TempDir::new("dmp_hw");
    let tdr = |ts| timed("Display", 4101, 3, ts, &[("", "nvlddmkm"), ("", "")]);
    let s1 = MockCommandRunner::new();
    s1.add_response(
        "EventID=4101",
        CmdOutput::ok(tdr("2026-08-20T10:15:30.0000000Z")),
    );
    empty_ev(&s1);
    assert!(find(&scan_in(dir.path(), s1).await.1, "crash_gpu_tdr_resets").is_none());

    let s2 = MockCommandRunner::new();
    s2.add_response(
        "EventID=4101",
        CmdOutput::ok(format!(
            "{}{}",
            tdr("2026-07-27T18:10:00.0000000Z"),
            tdr("2026-07-26T20:02:00.0000000Z")
        )),
    );
    empty_ev(&s2);
    assert!(
        find(&scan_in(dir.path(), s2).await.1, "crash_gpu_tdr_resets")
            .unwrap()
            .advice_only
    );

    let ev37 = |ts, c: &str| {
        timed(
            CPU_THROTTLE_PROVIDER,
            37,
            3,
            ts,
            &[("Group", "0"), ("Number", c)],
        )
    };
    let burst: String = (0..8)
        .map(|c| ev37("2026-08-20T08:00:01.0000000Z", &c.to_string()))
        .collect();
    let bm = MockCommandRunner::new();
    bm.add_response("EventID=37", CmdOutput::ok(burst));
    empty_ev(&bm);
    assert!(
        find(
            &scan_in(dir.path(), bm).await.1,
            "crash_cpu_firmware_throttling"
        )
        .is_none()
    );

    let rm = MockCommandRunner::new();
    rm.add_response(
        "EventID=37",
        CmdOutput::ok(format!(
            "{}{}{}",
            ev37("2026-08-20T14:00:00.0000000Z", "0"),
            ev37("2026-08-19T19:30:00.0000000Z", "0"),
            ev37("2026-08-18T11:15:00.0000000Z", "0")
        )),
    );
    empty_ev(&rm);
    assert!(
        find(
            &scan_in(dir.path(), rm).await.1,
            "crash_cpu_firmware_throttling"
        )
        .unwrap()
        .advice_only
    );

    for (out, want) in [
        (
            pcfg_de(80, 50),
            Some(ProcThrottleMax {
                ac_percent: 80,
                dc_percent: 50,
            }),
        ),
        (String::new(), None),
        (pcfg_de(101, 100), None),
        (pcfg("0x00000064", "UNKNOWN"), None),
        (pcfg("UNKNOWN", "0x00000064"), None),
    ] {
        assert_eq!(parse_proc_throttle_max(&out), want);
    }

    let dc = MockCommandRunner::new();
    dc.add_response("powercfg.exe", CmdOutput::ok(pcfg_de(100, 50)));
    dc.add_response("wevtutil.exe", CmdOutput::ok(""));
    assert!(
        find(
            &scan_in(dir.path(), dc).await.1,
            "crash_cpu_ac_throttle_limit"
        )
        .is_none()
    );

    let ac = MockCommandRunner::new();
    ac.add_response("powercfg.exe", CmdOutput::ok(pcfg_de(80, 100)));
    ac.add_response("wevtutil.exe", CmdOutput::ok(""));
    let cap = find(
        &scan_in(dir.path(), ac).await.1,
        "crash_cpu_ac_throttle_limit",
    )
    .unwrap()
    .clone();
    assert_eq!(
        (cap.severity, cap.risk_score, cap.is_selected),
        (Severity::Warning, RiskScore::Medium, false)
    );

    let ok = MockCommandRunner::new();
    ok.add_response("/query SCHEME_CURRENT", CmdOutput::ok(pcfg_de(80, 60)));
    ok.add_response("/setacvalueindex SCHEME_CURRENT", CmdOutput::ok(""));
    ok.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
    ok.add_response_after(
        "/setactive SCHEME_CURRENT",
        "/query SCHEME_CURRENT",
        CmdOutput::ok(pcfg_de(100, 60)),
    );
    CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(ok.clone()))
        .fix("crash_cpu_ac_throttle_limit", None)
        .await
        .unwrap();
    assert!(
        ok.executed().iter().any(|c| c
            == "powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100")
    );
    assert!(
        ok.executed()
            .iter()
            .any(|c| c == "powercfg.exe /setactive SCHEME_CURRENT")
    );

    for (q, s, want_active) in [
        (CmdOutput::ok(pcfg_de(80, 60)), CmdOutput::ok(""), true),
        (CmdOutput::failed(1, "denied"), CmdOutput::ok(""), true),
        (
            CmdOutput::ok(pcfg_de(80, 60)),
            CmdOutput::failed(5, "denied"),
            false,
        ),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("/query SCHEME_CURRENT", q);
        m.add_response("/setacvalueindex SCHEME_CURRENT", s);
        m.add_response("/setactive SCHEME_CURRENT", CmdOutput::ok(""));
        assert!(
            CrashAnalysisModule::with_runner(ModuleConfig::default(), Arc::new(m.clone()))
                .fix("crash_cpu_ac_throttle_limit", None)
                .await
                .is_err()
        );
        assert_eq!(
            m.executed()
                .iter()
                .any(|c| c == "powercfg.exe /setactive SCHEME_CURRENT"),
            want_active
        );
    }
}
