use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;

const MISSING_EXE: &str = r"C:\Program Files\WinMedicDeletedVendor\ghost.exe";
const SWITCHED_OFF_HISTORY: &[u8] =
    include_bytes!("../../tests/fixtures/files/history_scheduled_tasks_switched_off.bin");
const SB_UPDATE: &str = r"\Microsoft\Windows\PI\Secure-Boot-Update";

fn live_exe() -> String {
    std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}
fn inv(lines: Vec<String>) -> CmdOutput {
    CmdOutput::ok(lines.join("\r\n"))
}
fn drives(letter: char) -> u32 {
    match letter {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    }
}
fn tref(p: &str, n: &str) -> TaskRef {
    TaskRef {
        path: p.into(),
        name: n.into(),
    }
}
fn mod_with(lines: Vec<String>) -> ScheduledTasksModule {
    let m = MockCommandRunner::new();
    m.add_response("Schedule.Service", inv(lines));
    ScheduledTasksModule::with_runner(Arc::new(m))
}
fn mod_dis(lines: Vec<String>, out: CmdOutput) -> (ScheduledTasksModule, MockCommandRunner) {
    let m = MockCommandRunner::new();
    m.add_response("$task.Enabled = $false", out);
    m.add_response("Schedule.Service", inv(lines));
    (ScheduledTasksModule::with_runner(Arc::new(m.clone())), m)
}
fn sb_line(state: &str) -> String {
    format!(r"\Microsoft\Windows\PI\|Secure-Boot-Update|{state}|2147944153|0|")
}
fn logger(dir: &std::path::Path) -> AuditLogger {
    AuditLogger::with_dir_and_size(dir.to_path_buf(), crate::safety::audit::MAX_LOG_FILE_BYTES)
}
fn log_dir(name: &str, history: &[u8]) -> TempDir {
    let d = TempDir::new(&format!("tasks_{name}"));
    d.write_file("history.jsonl", history);
    d
}
fn mod_hist(name: &str, lines: Vec<String>) -> (ScheduledTasksModule, MockCommandRunner, TempDir) {
    let d = log_dir(name, SWITCHED_OFF_HISTORY);
    let m = MockCommandRunner::new();
    let out = inv(lines);
    m.add_response("$folders.Enqueue", out.clone());
    m.add_response("$t = $service.GetFolder", out);
    let tm =
        ScheduledTasksModule::with_runner(Arc::new(m.clone())).reading_history(logger(d.path()));
    (tm, m, d)
}
fn entry(a: &str, mod_id: &str, st: &str, details: &str) -> AuditEntry {
    AuditEntry {
        timestamp: "2026-11-13 10:00:00".into(),
        action_type: a.into(),
        module_id: mod_id.into(),
        title: "x".into(),
        status: st.into(),
        details: details.into(),
        duration_ms: None,
    }
}
fn ran_s(m: &MockCommandRunner, s: &str) -> bool {
    m.executed().iter().any(|c| c.ends_with(s))
}
fn toggled(m: &MockCommandRunner) -> bool {
    m.executed().iter().any(|c| {
        c.split(';')
            .map(str::trim)
            .any(|s| s.starts_with("$task.Enabled ="))
    })
}
fn count_toggle(m: &MockCommandRunner, clause: &str) -> usize {
    m.executed()
        .iter()
        .filter(|c| c.split(';').map(str::trim).any(|s| s == clause))
        .count()
}
fn has_tok(text: &str, needle: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|t| t.eq_ignore_ascii_case(needle))
}

#[test]
fn task_parsers_env_vars_and_missing_target_guards() {
    let p = ScheduledTasksModule::parse_task_line(r"\V\|B|Ready|0|0|C:\a|b.exe").unwrap();
    assert_eq!(
        (p.path.as_str(), p.name.as_str(), p.execute.as_str()),
        (r"\V\", "B", r"C:\a|b.exe")
    );
    assert_eq!(
        ScheduledTasksModule::parse_task_line(r"\V\|B|Ready|||C:\b.exe")
            .unwrap()
            .last_result,
        None
    );
    assert!(ScheduledTasksModule::parse_task_line(r"\V\|B|Ready").is_none());

    for b in BENIGN_TASK_RESULTS {
        assert!(
            !ScheduledTasksModule::parse_task_line(&format!(r"\V\|T|Ready|{b}|0|C:\t.exe"))
                .unwrap()
                .last_run_failed()
        );
    }
    for (line, fail) in [
        (r"\V\|T|Ready|2147942402|0|C:\t.exe", true),
        (r"\V\|T|Ready|268435456|0|", false),
        (r"\V\|T|Ready|2147942405|0|", true),
        (r"\V\|T|Ready|268435456|0|C:\t.exe", true),
        (r"\V\|T|Ready|1056|0|%windir%\system32\sc.exe", false),
        (r#"\V\|T|Ready|1056|0|"C:\Windows\System32\sc.exe""#, false),
        (r"\V\|T|Ready|1056|0|C:\Tools\x.exe", true),
    ] {
        assert_eq!(
            ScheduledTasksModule::parse_task_line(line)
                .unwrap()
                .last_run_failed(),
            fail,
            "{line}"
        );
    }
    assert_eq!(
        TaskOwner::of(r"\Microsoft\Windows\T\", "S"),
        TaskOwner::Windows
    );
    assert_eq!(
        TaskOwner::of(r"\", "CreateExplorerShellUnelevatedTask"),
        TaskOwner::Windows
    );
    assert_eq!(TaskOwner::of(r"\Microsoft\Office\", "U"), TaskOwner::Office);
    assert_eq!(
        TaskOwner::of(r"\Microsoft\WindowsUpdateLookalike\", "T"),
        TaskOwner::Other
    );
    assert_eq!(
        ScheduledTasksModule::parse_reported_state("x\r\nWINMEDIC_TASK_STATE=Disabled\r\n"),
        Some("Disabled".into())
    );
    assert_eq!(
        ScheduledTasksModule::parse_reported_state("WINMEDIC_TASK_STATE="),
        None
    );

    // Per-user vars stay unexpanded so elevated scans never misjudge them.
    for v in ["LOCALAPPDATA", "APPDATA", "USERPROFILE", "TEMP"] {
        let raw = format!(r"%{v}%\NoVendor\g.exe");
        assert_eq!(ScheduledTasksModule::expand_env_vars(&raw), raw);
        assert!(ScheduledTasksModule::missing_target(&raw, &drives).is_none());
    }
    for v in ["ProgramData", "windir"] {
        assert!(
            ScheduledTasksModule::missing_target(&format!(r"%{v}%\NoVendor\g.exe"), &drives)
                .is_some()
        );
    }
    let quoted = format!("\"{MISSING_EXE}\"");
    let verbatim = format!(r"\\?\{MISSING_EXE}");
    let unreadable = format!(r"{}\a?b.exe", crate::utils::cmd::windows_root().display());
    for (tgt, want) in [
        (r"C:\Users\%USERNAME%\AppData\x.exe", false),
        (r"%SystemRoot%\System32\cmd", false),
        (unreadable.as_str(), false),
        ("powershell.exe", false),
        (r"Z:\Tools\b.exe", false),
        (r"E:\Backup\r.exe", false),
        (r"\\srv\share\t.exe", false),
        (MISSING_EXE, true),
        (quoted.as_str(), true),
        (verbatim.as_str(), true),
    ] {
        assert_eq!(
            ScheduledTasksModule::missing_target(tgt, &drives).is_some(),
            want,
            "{tgt}"
        );
    }
    let fixed = |_: char| DRIVE_FIXED;
    let tmp = TempDir::new("sched_exts");
    for ext in ["exe", "com", "bat", "cmd"] {
        std::fs::write(tmp.join(format!("r_{ext}.{ext}")), b"").unwrap();
        assert_eq!(
            ScheduledTasksModule::missing_target(
                &tmp.join(format!("r_{ext}")).to_string_lossy(),
                &fixed
            ),
            None
        );
    }
    assert_ne!(
        ScheduledTasksModule::issue_id("sched_orphaned", r"\V\A B"),
        ScheduledTasksModule::issue_id("sched_orphaned", r"\V\A-B")
    );
}

#[tokio::test]
async fn scan_clean_classification_and_inventory_errors() {
    let mus = r"C:\WinMedicDoesNotExist\MusNotification.exe";
    for lines in [
        vec![r"\V\|N|Ready|0|0|Z:\b.exe".into()],
        vec![format!(r"\Microsoft\Windows\|A|Ready|0|0|{}", live_exe()), r"\Microsoft\Windows\|B|Ready|267011|0|powershell.exe".into()],
        vec![r"\Microsoft\Windows\Time Synchronization\|SynchronizeTime|Ready|1056|0|%windir%\system32\sc.exe".into()],
        vec![format!(r"\V\|G|Disabled|0|0|{MISSING_EXE}")],
        vec![format!(r"\|CreateExplorerShellUnelevatedTask|Ready|1073807364|0|{}", live_exe())],
        vec![format!(r"\Microsoft\Windows\UpdateOrchestrator\|USO_UxBroker|Ready|2147942402|1|{mus}")],
    ] {
        assert!(mod_with(lines).with_drive_type(Arc::new(drives)).scan(None).await.unwrap().is_empty());
    }

    let orphan = &mod_with(vec![
        format!(r"\V\|Ghost|Ready|0|0|{MISSING_EXE}"),
        format!(r"\Microsoft\Windows\|Ok|Ready|0|0|{}", live_exe()),
    ])
    .scan(None)
    .await
    .unwrap()[0];
    assert!(orphan.id.starts_with("sched_orphaned_") && orphan.is_selected && !orphan.advice_only);
    assert_eq!(
        (orphan.severity, orphan.risk_score, orphan.benefit),
        (
            Severity::Warning,
            RiskScore::Medium,
            Some(RepairBenefit::Leftovers)
        )
    );

    let failing = &mod_with(vec![format!(
        r"\V\|Flaky|Ready|2147942402|3|{}",
        live_exe()
    )])
    .scan(None)
    .await
    .unwrap()[0];
    assert!(
        failing.id.starts_with("sched_failing_")
            && !failing.is_selected
            && failing.benefit.is_none()
    );

    let both = mod_with(vec![format!(r"\V\|G|Ready|2147942402|2|{MISSING_EXE}")])
        .scan(None)
        .await
        .unwrap();
    assert!(both.len() == 1 && both[0].id.starts_with("sched_orphaned_"));

    let uso = mod_with(vec![
        format!(r"\Microsoft\Windows\UpdateOrchestrator\|USO_Core|Ready|0|0|C:\Gone\usoclient.exe"),
        format!(r"\V\|FakeUx|Ready|0|0|{mus}"),
    ])
    .scan(None)
    .await
    .unwrap();
    assert!(
        uso.iter()
            .find(|i| i.id
                == ScheduledTasksModule::issue_id(
                    "sched_orphaned",
                    r"\Microsoft\Windows\UpdateOrchestrator\USO_Core"
                ))
            .unwrap()
            .advice_only
    );
    assert!(
        !uso.iter()
            .find(|i| i.id == ScheduledTasksModule::issue_id("sched_orphaned", r"\V\FakeUx"))
            .unwrap()
            .advice_only
    );

    let err_m = MockCommandRunner::new();
    err_m.add_response("Schedule.Service", CmdOutput::failed(1, "denied"));
    assert!(
        ScheduledTasksModule::with_runner(Arc::new(err_m))
            .scan(None)
            .await
            .is_err()
    );

    let pm = MockCommandRunner::new();
    pm.add_response(
        "Schedule.Service",
        CmdOutput::with_output(1, format!(r"\V\|G|Ready|0|0|{MISSING_EXE}"), "denied"),
    );
    let pmod = ScheduledTasksModule::with_runner(Arc::new(pm));
    assert_eq!(pmod.scan(None).await.unwrap().len(), 1);
    assert_eq!(pmod.not_checked(), [PARTIAL_INVENTORY_NOT_CHECKED]);
}

#[tokio::test]
async fn owner_guards_com_safety_and_reverification() {
    for (line, id_path) in [
        (
            r"\Microsoft\Windows\DiskFootprint\|StorageSense|Ready|2147746132|0|".into(),
            r"\Microsoft\Windows\DiskFootprint\StorageSense",
        ),
        (
            format!(
                r"\Microsoft\Office\|Office Feature Updates|Ready|2147946720|0|{}",
                live_exe()
            ),
            r"\Microsoft\Office\Office Feature Updates",
        ),
    ] {
        let (m, mock) = mod_dis(vec![line], CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"));
        assert!(m.scan(None).await.unwrap().is_empty());
        assert!(
            m.fix(
                &ScheduledTasksModule::issue_id("sched_failing", id_path),
                None
            )
            .await
            .is_err()
                && !toggled(&mock)
        );
    }
    let off_t = tref(r"\Microsoft\Office\", "Office Feature Updates");
    let (om, omock) = mod_dis(
        vec![format!(
            r"\Microsoft\Office\|Office Feature Updates|Ready|0|0|{MISSING_EXE}"
        )],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let oi = om.scan(None).await.unwrap();
    assert!(
        !oi[0].advice_only
            && om.fix(&oi[0].id, None).await.is_ok()
            && ran_s(&omock, &ScheduledTasksModule::disable_script(&off_t))
    );

    // Brackets use literal COM; hostile quotes parse cleanly; refused disable never runs takeown/icacls.
    let br = tref(r"\V [1]\", "G [U]");
    let (bm, bmock) = mod_dis(
        vec![format!(r"\V [1]\|G [U]|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let bi = bm.scan(None).await.unwrap();
    bm.fix(&bi[0].id, None).await.unwrap();
    let ds = ScheduledTasksModule::disable_script(&br);
    let ss = ScheduledTasksModule::single_task_script(&br);
    assert!(
        ran_s(&bmock, &ds)
            && ran_s(&bmock, &ss)
            && !has_tok(&ds, "Disable-ScheduledTask")
            && !has_tok(&ss, "Enqueue")
    );

    let tricky = tref(
        r"\Microsoft\Windows\It's [h]\",
        "Evil'; Remove-Item C:\\Windows; '",
    );
    for s in [
        TASK_INVENTORY_SCRIPT.into(),
        ScheduledTasksModule::single_task_script(&tricky),
        ScheduledTasksModule::disable_script(&tricky),
        ScheduledTasksModule::enable_script(&tricky),
    ] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&s).await, 0);
    }
    let ref_m = MockCommandRunner::new();
    ref_m.add_response(
        "$task.Enabled = $false",
        CmdOutput::with_output(1, "", "denied"),
    );
    assert!(
        ScheduledTasksModule::with_runner(Arc::new(ref_m.clone()))
            .disable_task(&tref(
                r"\Microsoft\Windows\UpdateOrchestrator\",
                "USO_UxBroker"
            ))
            .await
            .is_err()
    );
    let ran = ref_m.executed().remove(0);
    assert!(!has_tok(&ran, "takeown") && !has_tok(&ran, "icacls"));

    let single = ScheduledTasksModule::single_task_script(&tref(r"\V\", "P"));
    assert!(single.starts_with("$ErrorActionPreference = 'Stop';"));
    assert!(
        !single
            .split("catch")
            .skip(1)
            .any(|a| a.trim_start().starts_with("{ exit 0 }"))
    );
    for req in [
        "[System.IO.FileNotFoundException]",
        "[System.IO.DirectoryNotFoundException]",
        "-2147024894",
        "-2147024893",
    ] {
        assert!(single.contains(req));
    }

    // Swallowed disable fails; confirmed succeeds; dynamic lookup works; unknown fails.
    let (sw, _) = mod_dis(
        vec![format!(r"\V\|G|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    assert!(
        sw.fix(&sw.scan(None).await.unwrap()[0].id, None)
            .await
            .is_err()
    );
    let (okm, _) = mod_dis(
        vec![format!(r"\V\|G|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    assert_eq!(
        okm.fix(&okm.scan(None).await.unwrap()[0].id, None)
            .await
            .unwrap(),
        format!("{TASK_MESSAGE_START}\\V\\G{SWITCHED_OFF_MESSAGE_END}")
    );
    assert!(
        mod_with(vec![])
            .fix("sched_orphaned_v_g_deadbeef", None)
            .await
            .is_err()
    );
    let (dm, dmock) = mod_dis(
        vec![r"\V\|Orph|Ready|0|0|C:\Gone\g.exe".into()],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    assert!(
        dm.fix(
            &ScheduledTasksModule::issue_id("sched_orphaned", r"\V\Orph"),
            None
        )
        .await
        .is_ok()
    );
    assert!(ran_s(
        &dmock,
        &ScheduledTasksModule::disable_script(&tref(r"\V\", "Orph"))
    ));

    // Reverification: missing toggles once; reinstalled/disabled/unregistered stay untouched.
    let dir = TempDir::new("task_rv");
    let prog = dir.join("tool.exe");
    let line = |st: &str| CmdOutput::ok(format!("\\V\\|U|{st}|0|0|{}", prog.display()));
    let uid = ScheduledTasksModule::issue_id("sched_orphaned", r"\V\U");
    let fm = |m: &MockCommandRunner| {
        ScheduledTasksModule::with_runner(Arc::new(m.clone()))
            .with_drive_type(Arc::new(|_| DRIVE_FIXED))
    };

    let m1 = MockCommandRunner::new();
    m1.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    m1.add_response("Schedule.Service", line("Ready"));
    let t1 = fm(&m1);
    t1.scan(None).await.unwrap();
    t1.fix(&uid, None).await.unwrap();
    assert_eq!(count_toggle(&m1, "$task.Enabled = $false"), 1);

    let m2 = MockCommandRunner::new();
    m2.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    m2.add_response("Schedule.Service", line("Ready"));
    let t2 = fm(&m2);
    t2.scan(None).await.unwrap();
    std::fs::write(&prog, b"x").unwrap();
    t2.fix(&uid, None).await.unwrap();
    assert!(!toggled(&m2));

    for rc in [line("Disabled"), CmdOutput::ok("")] {
        let m = MockCommandRunner::new();
        m.add_response("$task.Enabled = $false", CmdOutput::ok(""));
        m.add_response("GetTask('U')", rc);
        m.add_response("Schedule.Service", line("Ready"));
        let tm = fm(&m);
        tm.scan(None).await.unwrap();
        tm.fix(&uid, None).await.unwrap();
        assert!(!toggled(&m));
    }

    // COM access/RPC errors fail closed without toggling across all 3 paths.
    for fail in [
        CmdOutput::failed(1, "0x80070005"),
        CmdOutput::with_output(1, "warn", "0x800706BA"),
    ] {
        for inv_l in [
            format!(r"\V\|O|Ready|0|0|{MISSING_EXE}"),
            format!(r"\V\|F|Ready|2147942402|2|{}", live_exe()),
        ] {
            let m = MockCommandRunner::new();
            m.add_response("$folders.Enqueue", inv(vec![inv_l]));
            m.add_response("$t = $service.GetFolder", fail.clone());
            let tm = ScheduledTasksModule::with_runner(Arc::new(m.clone()));
            assert!(
                tm.fix(&tm.scan(None).await.unwrap()[0].id, None)
                    .await
                    .is_err()
                    && !toggled(&m)
            );
        }
        let (rm, rmock, _d) = mod_hist("re_err", vec![sb_line("Disabled")]);
        rmock.add_response_after("$folders.Enqueue", "$t = $service.GetFolder", fail);
        assert!(
            rm.fix(&rm.scan(None).await.unwrap()[0].id, None)
                .await
                .is_err()
                && !toggled(&rmock)
        );
    }
}

#[tokio::test]
async fn history_fixture_and_reenable_contracts() {
    let dir = log_dir("hist", SWITCHED_OFF_HISTORY);
    let entries = logger(dir.path()).history_mentioning(TASK_MESSAGE_START);
    assert_eq!(entries.len(), 24);
    let off = switched_off_by_winmedic(&entries);
    assert_eq!(off.len(), 19);
    for (t, d) in [
        (SB_UPDATE, Some("2026-08-22")),
        (
            r"\Microsoft\Office\Office Startup Maintenance",
            Some("2026-10-09"),
        ),
        (r"\Microsoft\Windows\Defrag\ScheduledDefrag", None),
    ] {
        assert_eq!(off.get(&t.to_lowercase()).map(String::as_str), d, "{t}");
    }
    let off_m = format!("{TASK_MESSAGE_START}\\A\\T{SWITCHED_OFF_MESSAGE_END}");
    let on_m = format!("{TASK_MESSAGE_START}\\A\\T{SWITCHED_ON_MESSAGE_END}");
    let fx = |d: &str| entry("FIX", "scheduled_tasks", "SUCCESS", d);
    for (list, want) in [
        (vec![fx(&off_m)], true),
        (
            vec![entry("DRYRUN", "scheduled_tasks", "SUCCESS", &off_m)],
            false,
        ),
        (
            vec![entry("FIX", "scheduled_tasks", "FAILED", &off_m)],
            false,
        ),
        (vec![fx(&off_m), fx(&on_m)], false),
        (vec![fx(&off_m), fx(&on_m), fx(&off_m)], true),
    ] {
        assert_eq!(switched_off_by_winmedic(&list).contains_key(r"\a\t"), want);
    }

    let (m, mock, ldir) = mod_hist("re_ok", vec![sb_line("Disabled")]);
    mock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    let i = m.scan(None).await.unwrap().remove(0);
    assert!(i.id.starts_with("sched_reenable_") && i.is_selected && !i.advice_only);
    let msg = m.fix(&i.id, None).await.unwrap();
    assert!(ran_s(
        &mock,
        &ScheduledTasksModule::enable_script(&tref(
            r"\Microsoft\Windows\PI\",
            "Secure-Boot-Update"
        ))
    ));
    logger(ldir.path()).log("FIX", "scheduled_tasks", &i.title, "SUCCESS", &msg);
    assert!(m.scan(None).await.unwrap().is_empty() && m.fix(&i.id, None).await.is_err());

    let (o, om, _d) = mod_hist(
        "re_o",
        vec![
            r"\Microsoft\Windows\Defrag\|ScheduledDefrag|Disabled|0|0|".into(),
            sb_line("Ready"),
            format!(r"\GoogleUserPEH\|H|Disabled|0|0|{MISSING_EXE}"),
            format!(r"\Microsoft\Windows\Location\|N|Disabled|0|0|{MISSING_EXE}"),
        ],
    );
    assert!(o.scan(None).await.unwrap().is_empty());
    assert!(
        o.fix(
            &ScheduledTasksModule::issue_id(
                "sched_reenable",
                r"\Microsoft\Windows\Defrag\ScheduledDefrag"
            ),
            None
        )
        .await
        .is_err()
            && !toggled(&om)
    );
    assert!(
        mod_with(vec![sb_line("Disabled")])
            .scan(None)
            .await
            .unwrap()
            .is_empty()
    );

    let (set, sm, _d2) = mod_hist("re_s", vec![sb_line("Disabled")]);
    let sb_id = set.scan(None).await.unwrap()[0].id.clone();
    sm.add_response_after(
        "$folders.Enqueue",
        "$t = $service.GetFolder",
        inv(vec![sb_line("Ready")]),
    );
    assert!(set.fix(&sb_id, None).await.is_ok() && !toggled(&sm));
    let (gone, gm, _d3) = mod_hist("re_g", vec![]);
    assert!(gone.fix(&sb_id, None).await.is_err() && !toggled(&gm));
    for ans in [
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
        CmdOutput::failed(1, "denied"),
    ] {
        let (rm, rmock, _d4) = mod_hist("re_r", vec![sb_line("Disabled")]);
        rmock.add_response("$task.Enabled = $true", ans);
        assert!(
            rm.fix(&rm.scan(None).await.unwrap()[0].id, None)
                .await
                .is_err()
        );
    }
}
