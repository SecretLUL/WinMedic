use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner, ps_json_script};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;

const MISSING: &str = r"C:\Program Files\WinMedicDeletedVendor\ghost.exe";
const HISTORY: &[u8] =
    include_bytes!("../../tests/fixtures/files/history_scheduled_tasks_switched_off.bin");
const SB_UPDATE: &str = r"\Microsoft\Windows\PI\Secure-Boot-Update";
const WIN: &str = r"\Microsoft\Windows\";
const USO: &str = r"\Microsoft\Windows\UpdateOrchestrator\";
const OFF: &str = r"\Microsoft\Office\";

fn tj(p: &str, n: &str, st: &str, r: Option<i64>, e: &str) -> String {
    serde_json::json!({"path":p,"name":n,"state":st,"last_result":r,"missed_runs":0,"execute":e})
        .to_string()
}
fn inv(items: Vec<String>) -> CmdOutput {
    CmdOutput::ok(format!("[{}]", items.join(",")))
}
fn drives(l: char) -> u32 {
    match l {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    }
}
fn mod_with(items: Vec<String>) -> ScheduledTasksModule {
    let m = MockCommandRunner::new();
    m.add_response("Schedule.Service", inv(items));
    ScheduledTasksModule::with_runner(Arc::new(m))
}
fn mod_dis(items: Vec<String>, out: CmdOutput) -> (ScheduledTasksModule, MockCommandRunner) {
    let m = MockCommandRunner::new();
    m.add_response("$task.Enabled = $false", out);
    m.add_response("Schedule.Service", inv(items));
    (ScheduledTasksModule::with_runner(Arc::new(m.clone())), m)
}
fn toggled(m: &MockCommandRunner) -> bool {
    m.executed().iter().any(|c| c.contains("$task.Enabled ="))
}
fn logger(dir: &std::path::Path) -> AuditLogger {
    AuditLogger::with_dir_and_size(dir.to_path_buf(), crate::safety::audit::MAX_LOG_FILE_BYTES)
}
fn mod_hist(name: &str, items: Vec<String>) -> (ScheduledTasksModule, MockCommandRunner, TempDir) {
    let d = TempDir::new(name);
    d.write_file("history.jsonl", HISTORY);
    let m = MockCommandRunner::new();
    let out = inv(items);
    m.add_response("$folders.Enqueue", out.clone());
    m.add_response("$t = $service.GetFolder", out);
    let tm =
        ScheduledTasksModule::with_runner(Arc::new(m.clone())).reading_history(logger(d.path()));
    (tm, m, d)
}

#[test]
fn task_results_owners_and_target_guards() {
    let task = |res, exec: &str| ScheduledTask {
        path: r"\V\".into(),
        name: "T".into(),
        state: "Ready".into(),
        last_result: res,
        missed_runs: 0,
        execute: exec.into(),
    };
    assert!(!task(None, r"C:\b.exe").last_run_failed());
    for &b in BENIGN_TASK_RESULTS {
        assert!(!task(Some(b), r"C:\t.exe").last_run_failed());
    }
    assert!(task(Some(2147942402), r"C:\t.exe").last_run_failed());
    assert!(!task(Some(1056), r"%windir%\system32\sc.exe").last_run_failed());
    assert_eq!(TaskOwner::of(WIN, "S"), TaskOwner::Windows);
    assert_eq!(TaskOwner::of(OFF, "U"), TaskOwner::Office);
    assert_eq!(TaskOwner::of(r"\Other\", "T"), TaskOwner::Other);

    // Per-user vars, remote, removable, and '?' paths are never flagged.
    for raw in [
        r"%LOCALAPPDATA%\G\g.exe",
        r"%APPDATA%\G\g.exe",
        r"Z:\Tools\b.exe",
        r"E:\Backup\r.exe",
        r"\\srv\share\t.exe",
        "powershell.exe",
    ] {
        assert!(
            ScheduledTasksModule::missing_target(raw, &drives).is_none(),
            "{raw}"
        );
    }
    for raw in [MISSING, r"%ProgramData%\NoVendor\g.exe"] {
        assert!(
            ScheduledTasksModule::missing_target(raw, &drives).is_some(),
            "{raw}"
        );
    }
}

#[tokio::test]
async fn scan_and_partial_inventory_error() {
    let le = std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let clean = vec![
        tj(r"\V\", "N", "Ready", Some(0), r"Z:\b.exe"),
        tj(WIN, "A", "Ready", Some(267011), "powershell.exe"),
        tj(r"\V\", "G", "Disabled", Some(0), MISSING),
        tj(
            USO,
            "USO_UxBroker",
            "Ready",
            Some(2147942402),
            r"C:\Gone\MusNotification.exe",
        ),
    ];
    let issues = mod_with(clean)
        .with_drive_type(Arc::new(drives))
        .scan(None)
        .await
        .unwrap();
    assert!(issues.is_empty());

    let orphan = &mod_with(vec![tj(r"\V\", "G", "Ready", Some(0), MISSING)])
        .scan(None)
        .await
        .unwrap()[0];
    assert!(orphan.id.starts_with("sched_orphaned_") && orphan.is_selected && !orphan.advice_only);
    let fail = &mod_with(vec![tj(r"\V\", "F", "Ready", Some(2147942402), &le)])
        .scan(None)
        .await
        .unwrap()[0];
    assert!(fail.id.starts_with("sched_failing_") && !fail.is_selected);

    let pm = MockCommandRunner::new();
    pm.add_response(
        "Schedule.Service",
        CmdOutput::with_output(1, tj(r"\V\", "G", "Ready", Some(0), MISSING), "denied"),
    );
    let pmod = ScheduledTasksModule::with_runner(Arc::new(pm));
    assert_eq!(pmod.scan(None).await.unwrap().len(), 1);
    assert_eq!(pmod.not_checked(), [PARTIAL_INVENTORY_NOT_CHECKED]);
}

#[tokio::test]
async fn owner_guards_com_safety_and_fail_closed() {
    let tricky = TaskRef {
        path: format!(r"{WIN}It's [h]\"),
        name: "Evil'; Remove-Item C:\\Windows; '".into(),
    };
    for s in [
        ps_json_script(TASK_INVENTORY_SCRIPT),
        ScheduledTasksModule::disable_script(&tricky),
        ScheduledTasksModule::enable_script(&tricky),
    ] {
        assert_eq!(crate::utils::cmd::powershell_parse_errors(&s).await, 0);
    }
    let (sw, _) = mod_dis(
        vec![tj(r"\V\", "G", "Ready", Some(0), MISSING)],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    assert!(
        sw.fix(&sw.scan(None).await.unwrap()[0].id, None)
            .await
            .is_err()
    );

    let (okm, _) = mod_dis(
        vec![tj(r"\V\", "G", "Ready", Some(0), MISSING)],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    assert!(
        okm.fix(&okm.scan(None).await.unwrap()[0].id, None)
            .await
            .is_ok()
    );

    // COM access error fails closed without toggling.
    let m = MockCommandRunner::new();
    m.add_response(
        "$folders.Enqueue",
        inv(vec![tj(r"\V\", "O", "Ready", Some(0), MISSING)]),
    );
    m.add_response(
        "$t = $service.GetFolder",
        CmdOutput::failed(1, "0x80070005"),
    );
    let tm = ScheduledTasksModule::with_runner(Arc::new(m.clone()));
    assert!(
        tm.fix(&tm.scan(None).await.unwrap()[0].id, None)
            .await
            .is_err()
    );
    assert!(!toggled(&m));
}

#[tokio::test]
async fn history_fixture_and_reenable() {
    let d = TempDir::new("tasks_hist");
    d.write_file("history.jsonl", HISTORY);
    let off = switched_off_by_winmedic(&logger(d.path()).history_mentioning(TASK_MESSAGE_START));
    assert_eq!(off.len(), 19);
    assert_eq!(
        off.get(&SB_UPDATE.to_lowercase()).map(String::as_str),
        Some("2026-08-22")
    );

    let sb = tj(
        r"\Microsoft\Windows\PI\",
        "Secure-Boot-Update",
        "Disabled",
        Some(2147944153),
        "",
    );
    let (m, mock, _d) = mod_hist("re_ok", vec![sb.clone()]);
    mock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    let i = m.scan(None).await.unwrap().remove(0);
    assert!(i.id.starts_with("sched_reenable_") && i.is_selected);
    assert!(m.fix(&i.id, None).await.is_ok());

    let (rm, rmock, _d2) = mod_hist("re_r", vec![sb]);
    rmock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    assert!(
        rm.fix(&rm.scan(None).await.unwrap()[0].id, None)
            .await
            .is_err()
    );
}
