use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;

/// A target that is absolute and definitely gone, in a directory no test machine has.
const MISSING_EXE: &str = r"C:\Program Files\WinMedicDeletedVendor\ghost.exe";

/// Every repair of this module in the development PC's `history.jsonl`:
/// 24 tasks switched off between 2026-08-22 and 2026-10-09, 19 different
/// ones, 14 of them Windows' own.
const SWITCHED_OFF_HISTORY: &[u8] =
    include_bytes!("../../tests/fixtures/files/history_scheduled_tasks_switched_off.bin");
const SECURE_BOOT_UPDATE: &str = r"\Microsoft\Windows\PI\Secure-Boot-Update";

/// A target that certainly exists while the test runs: the test binary.
fn live_exe() -> String {
    std::env::current_exe()
        .expect("the test binary has a path")
        .to_string_lossy()
        .into_owned()
}

fn inventory(lines: Vec<String>) -> CmdOutput {
    CmdOutput::ok(lines.join("\r\n"))
}

/// Deterministic drive-type map: C: fixed disk, E: USB stick, Z: mapped share.
fn drives(letter: char) -> u32 {
    match letter {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    }
}

fn task_ref(path: &str, name: &str) -> TaskRef {
    TaskRef {
        path: path.to_string(),
        name: name.to_string(),
    }
}

fn module_with(lines: Vec<String>) -> ScheduledTasksModule {
    let mock = MockCommandRunner::new();
    mock.add_response("Schedule.Service", inventory(lines));
    ScheduledTasksModule::with_runner(Arc::new(mock))
}

fn module_with_disable(
    lines: Vec<String>,
    disable_out: CmdOutput,
) -> (ScheduledTasksModule, MockCommandRunner) {
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", disable_out);
    mock.add_response("Schedule.Service", inventory(lines));
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
    (module, mock)
}

fn secure_boot_update(state: &str) -> String {
    format!(r"\Microsoft\Windows\PI\|Secure-Boot-Update|{state}|2147944153|0|")
}

fn log_dir(name: &str, history: &[u8]) -> TempDir {
    let dir = TempDir::new(&format!("tasks_{name}"));
    dir.write_file("history.jsonl", history);
    dir
}

fn logger(dir: &std::path::Path) -> AuditLogger {
    AuditLogger::with_dir_and_size(dir.to_path_buf(), crate::safety::audit::MAX_LOG_FILE_BYTES)
}

fn module_with_history(
    name: &str,
    lines: Vec<String>,
) -> (ScheduledTasksModule, MockCommandRunner, TempDir) {
    let dir = log_dir(name, SWITCHED_OFF_HISTORY);
    let mock = MockCommandRunner::new();
    let out = inventory(lines);
    mock.add_response("$folders.Enqueue", out.clone());
    mock.add_response("$t = $service.GetFolder", out);
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()))
        .reading_history(logger(dir.path()));
    (module, mock, dir)
}

fn entry(action: &str, module: &str, status: &str, details: &str) -> AuditEntry {
    AuditEntry {
        timestamp: "2026-11-13 10:00:00".to_string(),
        action_type: action.to_string(),
        module_id: module.to_string(),
        title: "x".to_string(),
        status: status.to_string(),
        details: details.to_string(),
        duration_ms: None,
    }
}

fn ran_script(mock: &MockCommandRunner, script: &str) -> bool {
    mock.executed().iter().any(|c| c.ends_with(script))
}

fn count_toggles(mock: &MockCommandRunner, clause: &str) -> usize {
    mock.executed()
        .iter()
        .filter(|c| c.split(';').map(str::trim).any(|s| s == clause))
        .count()
}

fn ran_any_toggle(mock: &MockCommandRunner) -> bool {
    mock.executed().iter().any(|c| {
        c.split(';')
            .map(str::trim)
            .any(|s| s.starts_with("$task.Enabled ="))
    })
}

fn has_token_ci(text: &str, needle: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .any(|tok| tok.eq_ignore_ascii_case(needle))
}

// ============================================================================
// Line Parsing, Failure Classification, Ownership & State Parsing
// ============================================================================

#[test]
fn parse_task_line_handles_pipes_missing_fields_and_empty_info() {
    let piped =
        ScheduledTasksModule::parse_task_line(r"\Vendor\|Backup|Ready|0|0|C:\Tools\odd|name.exe")
            .unwrap();
    assert_eq!(piped.path, r"\Vendor\");
    assert_eq!(piped.name, "Backup");
    assert_eq!(piped.execute, r"C:\Tools\odd|name.exe");

    // Empty `Get-ScheduledTaskInfo` fields stay `None` rather than 0.
    let empty_info =
        ScheduledTasksModule::parse_task_line(r"\Vendor\|Backup|Ready|||C:\Tools\b.exe").unwrap();
    assert_eq!(empty_info.last_result, None);
    assert!(!empty_info.last_run_failed());

    for bad in [r"\Vendor\|Backup|Ready", "", "   "] {
        assert!(
            ScheduledTasksModule::parse_task_line(bad).is_none(),
            "{bad}"
        );
    }
}

#[test]
fn last_run_failed_distinguishes_benign_com_hresults_and_sc_1056() {
    for benign in BENIGN_TASK_RESULTS {
        let line = format!(r"\V\|T|Ready|{benign}|0|C:\t.exe");
        let task = ScheduledTasksModule::parse_task_line(&line).unwrap();
        assert!(!task.last_run_failed(), "0x{benign:X} must not count");
    }

    // #258 real inventory results, COM HRESULTs, and `sc.exe` exit code 1056.
    for (case, line, expected_failed) in [
        ("file_not_found", r"\V\|T|Ready|2147942402|0|C:\t.exe", true),
        (
            "explorer_informational_0x40010004",
            r"\|CreateExplorerShellUnelevatedTask|Ready|1073807364|0|C:\WINDOWS\explorer.exe",
            false,
        ),
        (
            "com_non_failure_hresult_0x10000000",
            r"\Microsoft\Windows\BrokerInfrastructure\|BgTaskRegistrationMaintenanceTask|Ready|268435456|0|",
            false,
        ),
        (
            "com_informational_0x40010004",
            r"\V\|T|Ready|1073807364|0|",
            false,
        ),
        (
            "com_access_denied_0x80070005",
            r"\V\|T|Ready|2147942405|0|",
            true,
        ),
        (
            "exe_0x10000000_is_failure",
            r"\V\|T|Ready|268435456|0|C:\t.exe",
            true,
        ),
        ("exe_exit_1", r"\V\|T|Ready|1|0|C:\t.exe", true),
        (
            "sc_1056_env_var",
            r"\V\|T|Ready|1056|0|%windir%\system32\sc.exe",
            false,
        ),
        (
            "sc_1056_uppercase",
            r"\V\|T|Ready|1056|0|C:\WINDOWS\System32\SC.EXE",
            false,
        ),
        (
            "sc_1056_quoted",
            r#"\V\|T|Ready|1056|0|"C:\Windows\System32\sc.exe""#,
            false,
        ),
        ("sc_1056_bare", r"\V\|T|Ready|1056|0|sc.exe", false),
        ("non_sc_1056", r"\V\|T|Ready|1056|0|C:\Tools\desc.exe", true),
    ] {
        let task = ScheduledTasksModule::parse_task_line(line).unwrap();
        assert_eq!(task.last_run_failed(), expected_failed, "{case}");
    }
}

#[test]
fn windows_own_tasks_are_told_by_their_folder() {
    for (path, name, expected) in [
        (
            r"\Microsoft\Windows\Time Synchronization\",
            "SynchronizeTime",
            TaskOwner::Windows,
        ),
        (
            r"\microsoft\windows\DiskCleanup\",
            "SilentCleanup",
            TaskOwner::Windows,
        ),
        (
            r"\",
            "CreateExplorerShellUnelevatedTask",
            TaskOwner::Windows,
        ),
        (
            r"\Microsoft\Office\",
            "Office Feature Updates",
            TaskOwner::Office,
        ),
        (
            r"\Microsoft\WindowsUpdateLookalike\",
            "Task",
            TaskOwner::Other,
        ),
        (r"\", "Vendor Updater", TaskOwner::Other),
        (r"\Vendor\Microsoft\Windows\", "Task", TaskOwner::Other),
        (r"\", "", TaskOwner::Other),
    ] {
        assert_eq!(TaskOwner::of(path, name), expected, "{path}{name}");
    }
}

#[test]
fn parse_reported_state_cases() {
    for (raw, expected) in [
        ("WINMEDIC_TASK_STATE=", None),
        ("", None),
        (
            "noise\r\nWINMEDIC_TASK_STATE=Disabled\r\n",
            Some("Disabled".to_string()),
        ),
    ] {
        assert_eq!(ScheduledTasksModule::parse_reported_state(raw), expected);
    }
}

// ============================================================================
// Environment Variable Expansion, Missing Target Safety & Issue IDs
// ============================================================================

#[test]
fn expand_env_vars_and_per_user_guards() {
    // Unset variable and lone `%` survive verbatim; unset var stays out of orphan checks.
    let unset = r"%WinMedicUnsetTestVar%\tool.exe";
    assert_eq!(ScheduledTasksModule::expand_env_vars(unset), unset);
    assert!(ScheduledTasksModule::missing_target(unset, &drives).is_none());
    assert_eq!(
        ScheduledTasksModule::expand_env_vars(r"C:\100%\tool.exe"),
        r"C:\100%\tool.exe"
    );

    if let Ok(root) = std::env::var("SystemRoot") {
        assert_eq!(
            ScheduledTasksModule::expand_env_vars(r"%SystemRoot%\system32\x.exe"),
            format!(r"{root}\system32\x.exe")
        );
    }

    // #268: Per-user variables are left unexpanded so elevated scans never misjudge them.
    for variable in [
        "LOCALAPPDATA",
        "localappdata",
        "APPDATA",
        "USERPROFILE",
        "TEMP",
    ] {
        let raw = format!(r"%{variable}%\WinMedicNoSuchVendor\ghost.exe");
        assert_eq!(ScheduledTasksModule::expand_env_vars(&raw), raw);
        assert!(
            ScheduledTasksModule::missing_target(&raw, &drives).is_none(),
            "{raw}"
        );
    }
    // Machine-wide variables are still judged.
    for machine_var in ["ProgramData", "windir"] {
        let raw = format!(r"%{machine_var}%\WinMedicNoSuchVendor\ghost.exe");
        assert!(
            ScheduledTasksModule::missing_target(&raw, &drives).is_some(),
            "{raw}"
        );
    }
}

#[test]
fn missing_target_flags_only_provably_absent_fixed_drive_binaries() {
    let fixed = |_: char| DRIVE_FIXED;
    let real_cmd = crate::utils::cmd::windows_root()
        .join(r"system32\cmd.exe")
        .to_string_lossy()
        .into_owned();
    let unreadable = format!(r"{}\a?b.exe", crate::utils::cmd::windows_root().display());
    assert!(std::path::Path::new(&unreadable).try_exists().is_err());

    let quoted_missing = format!("\"{MISSING_EXE}\"");
    let verbatim_missing = format!(r"\\?\{MISSING_EXE}");

    for (case, target, expect_missing) in [
        (
            "mid_path_var",
            r"C:\Users\%USERNAME%\AppData\Local\App\tool.exe",
            false,
        ),
        (
            "extensionless_system_cmd",
            r"%SystemRoot%\System32\cmd",
            false,
        ),
        ("unreadable_wildcard_char", unreadable.as_str(), false),
        ("bare_path_resolved", "powershell.exe", false),
        ("relative_path", r"..\tools\run.bat", false),
        ("empty", "", false),
        ("whitespace", "   ", false),
        ("existing_cmd", real_cmd.as_str(), false),
        // #216: non-fixed drives and UNC shares never count as orphaned.
        ("mapped_share_z", r"Z:\Tools\backup.exe", false),
        ("usb_drive_e", r"E:\Backup\run.exe", false),
        ("unknown_drive_y", r"Y:\Gone\tool.exe", false),
        ("unc_share", r"\\winmedic.invalid\share\tool.exe", false),
        (
            "verbatim_unc",
            r"\\?\UNC\winmedic.invalid\share\tool.exe",
            false,
        ),
        // Provably missing on fixed drive C:.
        ("missing_abs", MISSING_EXE, true),
        ("missing_quoted", quoted_missing.as_str(), true),
        ("missing_verbatim", verbatim_missing.as_str(), true),
    ] {
        assert_eq!(
            ScheduledTasksModule::missing_target(target, &drives).is_some(),
            expect_missing,
            "{case}: {target}"
        );
    }

    // Extensionless executables resolving to .exe, .com, .bat, .cmd in a temp dir.
    let tmp = TempDir::new("sched_exts");
    for ext in ["exe", "com", "bat", "cmd"] {
        let stem = tmp.join(format!("task_runner_{ext}"));
        std::fs::write(tmp.join(format!("task_runner_{ext}.{ext}")), b"").unwrap();
        assert_eq!(
            ScheduledTasksModule::missing_target(&stem.to_string_lossy(), &fixed),
            None,
            "extensionless .{ext} should be recognized"
        );
    }
    let missing_stem = tmp.join("no_such_task_binary");
    assert!(
        ScheduledTasksModule::missing_target(&missing_stem.to_string_lossy(), &fixed).is_some()
    );
}

#[test]
fn issue_id_is_stable_and_separates_punctuation_variants() {
    let a = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Nightly Backup");
    let b = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Nightly-Backup");
    assert_ne!(a, b, "hash suffix must separate punctuation variants");
    assert!(a.starts_with("sched_orphaned_"));
    assert!(a.split('_').any(|seg| seg == "nightly"));

    let full = r"\Microsoft\Windows\Foo\Bar";
    assert_eq!(
        ScheduledTasksModule::issue_id("sched_failing", full),
        ScheduledTasksModule::issue_id("sched_failing", full)
    );
}

// ============================================================================
// Scan Contracts & Inventory Error Handling
// ============================================================================

#[tokio::test]
async fn scan_leaves_healthy_disabled_mapped_and_retired_tasks_clean() {
    let missing_mus = r"C:\WinMedicDoesNotExist\MusNotification.exe";
    let clean_cases: [(&str, Vec<String>); 6] = [
        (
            "mapped_drive",
            vec![r"\Vendor\|Nightly Backup|Ready|0|0|Z:\Tools\backup.exe".to_string()],
        ),
        (
            "healthy_machine",
            vec![
                format!(r"\Microsoft\Windows\|A|Ready|0|0|{}", live_exe()),
                r"\Microsoft\Windows\|B|Ready|267011|0|powershell.exe".to_string(),
                r"\Microsoft\Windows\|C|Disabled|267010|0|".to_string(),
            ],
        ),
        (
            "synchronize_time_sc_1056",
            vec![r"\Microsoft\Windows\Time Synchronization\|SynchronizeTime|Ready|1056|0|%windir%\system32\sc.exe".to_string()],
        ),
        (
            "already_disabled_tasks",
            vec![
                format!(r"\Vendor\|Ghost Updater|Disabled|0|0|{MISSING_EXE}"),
                format!(r"\Vendor\|Flaky Sync|Disabled|2147942402|3|{}", live_exe()),
            ],
        ),
        (
            "explorer_own_root_task",
            vec![
                format!(r"\|CreateExplorerShellUnelevatedTask|Ready|1073807364|0|{}", live_exe()),
                format!(r"\|CreateExplorerShellUnelevatedTask|Ready|1|0|{}", live_exe()),
            ],
        ),
        (
            "retired_mus_notification_tasks",
            vec![
                format!(r"\Microsoft\Windows\UpdateOrchestrator\|USO_UxBroker|Ready|2147942402|1|{missing_mus}"),
                format!(r"\Microsoft\Windows\UpdateOrchestrator\|Reboot_AC|Ready|0|0|{missing_mus}"),
                format!(r"\microsoft\windows\updateorchestrator\|MusUx_LogonUpdateResults|Ready|0|0|{missing_mus}"),
            ],
        ),
    ];

    for (case, lines) in clean_cases {
        let module = module_with(lines).with_drive_type(Arc::new(drives));
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let issues = module.scan(Some(tx)).await.unwrap();
        assert!(
            issues.is_empty(),
            "{case}: expected no findings, got {issues:?}"
        );
        if case == "retired_mus_notification_tasks" {
            let mut logs = Vec::new();
            while let Ok(p) = rx.try_recv() {
                logs.extend(p.log_message);
            }
            assert!(
                logs.iter().any(|l| has_token_ci(l, "USO_UxBroker")),
                "expected progress log naming retired task: {logs:?}"
            );
        }
    }

    // Disabling a previously reported orphaned task removes the finding on the next scan.
    let before = module_with(vec![format!(
        r"\Vendor\|Ghost Updater|Ready|0|0|{MISSING_EXE}"
    )]);
    assert_eq!(before.scan(None).await.unwrap().len(), 1);
    let after = module_with(vec![format!(
        r"\Vendor\|Ghost Updater|Disabled|0|0|{MISSING_EXE}"
    )]);
    assert!(after.scan(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn scan_classifies_orphaned_failing_and_owner_findings_accurately() {
    // 1. Third-party orphaned task vs healthy Windows task.
    let issues = module_with(vec![
        format!(r"\Vendor\|Ghost Updater|Ready|0|0|{MISSING_EXE}"),
        format!(r"\Microsoft\Windows\|Healthy|Ready|0|0|{}", live_exe()),
    ])
    .scan(None)
    .await
    .unwrap();
    assert_eq!(issues.len(), 1);
    let orphan = &issues[0];
    assert!(orphan.id.starts_with("sched_orphaned_"));
    assert_eq!(orphan.severity, Severity::Warning);
    assert_eq!(orphan.risk_score, RiskScore::Medium);
    assert_eq!(orphan.benefit, Some(RepairBenefit::Leftovers));
    assert_eq!(orphan.pace, Some(RepairPace::Quick));
    assert!(orphan.is_selected && !orphan.advice_only);
    assert_eq!(orphan.fix_steps.len(), 1);

    // 2. Failing third-party task: unticked, no benefit badge, Warning on missed runs.
    let failing_issues = module_with(vec![format!(
        r"\Vendor\|Flaky Sync|Ready|2147942402|3|{}",
        live_exe()
    )])
    .scan(None)
    .await
    .unwrap();
    assert_eq!(failing_issues.len(), 1);
    let failing = &failing_issues[0];
    assert!(failing.id.starts_with("sched_failing_"));
    assert!(!failing.is_selected && !failing.advice_only);
    assert_eq!(failing.benefit, None);
    assert_eq!(failing.pace, Some(RepairPace::Quick));
    assert_eq!(failing.severity, Severity::Warning);
    assert!(
        failing
            .technical_details
            .lines()
            .any(|l| l == "NumberOfMissedRuns: 3")
    );

    // 3. Dead target that also failed its last run is reported once as orphaned.
    let both = module_with(vec![format!(
        r"\Vendor\|Ghost|Ready|2147942402|2|{MISSING_EXE}"
    )])
    .scan(None)
    .await
    .unwrap();
    assert_eq!(both.len(), 1);
    assert!(both[0].id.starts_with("sched_orphaned_"));

    // 4. Third-party failing task in root folder is repairable; Windows orphan is advice-only.
    let root_third_party = module_with(vec![format!(r"\|Some Updater|Ready|1|0|{}", live_exe())])
        .scan(None)
        .await
        .unwrap();
    assert_eq!(root_third_party.len(), 1);
    assert!(!root_third_party[0].advice_only);

    let win_orphan = module_with(vec![format!(
        r"\Microsoft\Windows\Example\|Ghost|Ready|0|0|{MISSING_EXE}"
    )])
    .scan(None)
    .await
    .unwrap();
    assert_eq!(win_orphan.len(), 1);
    assert!(win_orphan[0].id.starts_with("sched_orphaned_"));
    assert!(win_orphan[0].advice_only && !win_orphan[0].is_selected);
    assert!(win_orphan[0].fix_steps.is_empty());

    // 5. Non-MusNotification UpdateOrchestrator task stays Windows advice;
    //    third-party task targeting MusNotification.exe stays a repairable orphan.
    let missing_mus = r"C:\WinMedicDoesNotExist\MusNotification.exe";
    let missing_uso = r"C:\WinMedicDoesNotExist\usoclient.exe";
    let mixed = module_with(vec![
        format!(r"\Microsoft\Windows\UpdateOrchestrator\|USO_Core|Ready|0|0|{missing_uso}"),
        format!(r"\Vendor\|FakeUxBroker|Ready|0|0|{missing_mus}"),
    ])
    .scan(None)
    .await
    .unwrap();
    assert_eq!(mixed.len(), 2, "{mixed:?}");
    let uso_id = ScheduledTasksModule::issue_id(
        "sched_orphaned",
        r"\Microsoft\Windows\UpdateOrchestrator\USO_Core",
    );
    let vendor_id = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\FakeUxBroker");
    let uso = mixed
        .iter()
        .find(|i| i.id == uso_id)
        .expect("USO_Core finding");
    let vendor = mixed
        .iter()
        .find(|i| i.id == vendor_id)
        .expect("FakeUxBroker finding");
    assert!(uso.advice_only && !uso.is_selected);
    assert!(!vendor.advice_only);
}

#[tokio::test]
async fn inventory_errors_fail_closed_or_record_partial_not_checked() {
    // Unreadable inventory fails the module.
    let err_mock = MockCommandRunner::new();
    err_mock.add_response(
        "Schedule.Service",
        CmdOutput::failed(1, "Access to the task scheduler service was denied."),
    );
    assert!(
        ScheduledTasksModule::with_runner(Arc::new(err_mock))
            .scan(None)
            .await
            .is_err()
    );

    // Non-zero exit with partial stdout still reports parsed findings and records not_checked.
    let partial_mock = MockCommandRunner::new();
    partial_mock.add_response(
        "Schedule.Service",
        CmdOutput::with_output(
            1,
            format!(r"\Vendor\|Ghost Updater|Ready|0|0|{MISSING_EXE}"),
            "Access denied on one folder",
        ),
    );
    let partial_mod = ScheduledTasksModule::with_runner(Arc::new(partial_mock));
    let issues = partial_mod.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(partial_mod.not_checked(), [PARTIAL_INVENTORY_NOT_CHECKED]);
}

// ============================================================================
// Repair Guards, COM Quoting/Security & Pre-Disable Re-Verification
// ============================================================================

#[tokio::test]
async fn owner_repair_guards_protect_windows_and_office_failing_tasks() {
    // #172/#259: Failing Windows task -> no finding (logged), fix refused, never disabled.
    let (win_mod, win_mock) = module_with_disable(
        vec![r"\Microsoft\Windows\DiskFootprint\|StorageSense|Ready|2147746132|0|".to_string()],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    assert!(win_mod.scan(Some(tx)).await.unwrap().is_empty());
    let mut logs = Vec::new();
    while let Ok(p) = rx.try_recv() {
        logs.extend(p.log_message);
    }
    assert!(logs.iter().any(|l| has_token_ci(l, "StorageSense")));
    let win_id = ScheduledTasksModule::issue_id(
        "sched_failing",
        r"\Microsoft\Windows\DiskFootprint\StorageSense",
    );
    assert!(win_mod.fix(&win_id, None).await.is_err());
    assert!(!ran_any_toggle(&win_mock));

    // #171/#259: Failing Office task -> no finding, fix refused, never disabled.
    let (off_mod, off_mock) = module_with_disable(
        vec![format!(
            r"\Microsoft\Office\|Office Feature Updates|Ready|2147946720|0|{}",
            live_exe()
        )],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    assert!(off_mod.scan(None).await.unwrap().is_empty());
    let off_id = ScheduledTasksModule::issue_id(
        "sched_failing",
        r"\Microsoft\Office\Office Feature Updates",
    );
    assert!(off_mod.fix(&off_id, None).await.is_err());
    assert!(!ran_any_toggle(&off_mock));

    // Office task whose program is gone is a leftover and CAN still be switched off.
    let office_task = task_ref(r"\Microsoft\Office\", "Office Feature Updates");
    let (off_orphan_mod, off_orphan_mock) = module_with_disable(
        vec![format!(
            r"\Microsoft\Office\|Office Feature Updates|Ready|0|0|{MISSING_EXE}"
        )],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let issues = off_orphan_mod.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].id.starts_with("sched_orphaned_") && !issues[0].advice_only);
    assert!(off_orphan_mod.fix(&issues[0].id, None).await.is_ok());
    assert!(ran_script(
        &off_orphan_mock,
        &ScheduledTasksModule::disable_script(&office_task)
    ));
}

#[tokio::test]
async fn com_disable_handles_brackets_and_escapes_hostile_names() {
    // 1. Brackets in folder and task name use literal COM API (never wildcard Disable-ScheduledTask)
    //    and single-task recheck avoids dumping the full inventory queue.
    let bracket_task = task_ref(r"\Vendor [1]\", "Ghost [Updater]");
    let (module, mock) = module_with_disable(
        vec![format!(
            r"\Vendor [1]\|Ghost [Updater]|Ready|0|0|{MISSING_EXE}"
        )],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let issues = module.scan(None).await.unwrap();
    let msg = module.fix(&issues[0].id, None).await.unwrap();
    assert_eq!(
        msg,
        format!("{TASK_MESSAGE_START}\\Vendor [1]\\Ghost [Updater]{SWITCHED_OFF_MESSAGE_END}")
    );
    let expected_disable = ScheduledTasksModule::disable_script(&bracket_task);
    let expected_single = ScheduledTasksModule::single_task_script(&bracket_task);
    assert!(ran_script(&mock, &expected_disable));
    assert!(ran_script(&mock, &expected_single));
    assert!(!has_token_ci(&expected_disable, "Disable-ScheduledTask"));
    assert!(!has_token_ci(&expected_single, "Enqueue"));

    // 2. Hostile single quotes in task name cannot break out of PowerShell string literal.
    let hostile = r"Evil'; Remove-Item -Recurse C:\Windows; '";
    let hostile_task = task_ref(r"\Vendor\", hostile);
    let (h_mod, h_mock) = module_with_disable(
        vec![format!(r"\Vendor\|{hostile}|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let h_issues = h_mod.scan(None).await.unwrap();
    h_mod.fix(&h_issues[0].id, None).await.unwrap();
    let hostile_script = ScheduledTasksModule::disable_script(&hostile_task);
    assert!(ran_script(&h_mock, &hostile_script));
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&hostile_script).await,
        0
    );
}

#[tokio::test]
async fn disable_fix_verifies_reported_state_and_resolves_without_prior_scan() {
    // Swallowed disable (exit 0 but state stays Ready) returns Err.
    let (swallow_mod, _) = module_with_disable(
        vec![format!(r"\Vendor\|Ghost Updater|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    let issues = swallow_mod.scan(None).await.unwrap();
    assert!(swallow_mod.fix(&issues[0].id, None).await.is_err());

    // Confirmed disable succeeds with exact audit-log message contract.
    let (ok_mod, _) = module_with_disable(
        vec![format!(r"\Vendor\|Ghost Updater|Ready|0|0|{MISSING_EXE}")],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let ok_issues = ok_mod.scan(None).await.unwrap();
    assert_eq!(
        ok_mod.fix(&ok_issues[0].id, None).await.unwrap(),
        format!("{TASK_MESSAGE_START}\\Vendor\\Ghost Updater{SWITCHED_OFF_MESSAGE_END}")
    );

    // Fix without prior scan on empty system or unknown ID refuses instead of guessing.
    let empty_mod = module_with(Vec::new());
    for id in ["sched_orphaned_vendor_ghost_deadbeef", "something_else"] {
        assert!(empty_mod.fix(id, None).await.is_err(), "{id}");
    }

    // Fix without prior scan dynamically queries Task Scheduler when the task exists.
    let dyn_task = task_ref(r"\Vendor\", "Orphaned Task");
    let (dyn_mod, dyn_mock) = module_with_disable(
        vec![r"\Vendor\|Orphaned Task|Ready|0|0|C:\Gone\ghost.exe".to_string()],
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    let issue_id = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Orphaned Task");
    assert_eq!(
        dyn_mod.fix(&issue_id, None).await.unwrap(),
        format!("{TASK_MESSAGE_START}\\Vendor\\Orphaned Task{SWITCHED_OFF_MESSAGE_END}")
    );
    assert!(ran_script(
        &dyn_mock,
        &ScheduledTasksModule::disable_script(&dyn_task)
    ));
}

#[tokio::test]
async fn reverification_leaves_settled_tasks_alone_before_disabling() {
    let dir = TempDir::new("task_program_back");
    let program = dir.join("tool.exe");
    let line = |state: &str| {
        CmdOutput::ok(format!(
            "\\Vendor\\|Updater|{state}|0|0|{}",
            program.display()
        ))
    };
    let issue_id = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Updater");
    let fixed_mod = |mock: &MockCommandRunner| {
        ScheduledTasksModule::with_runner(Arc::new(mock.clone()))
            .with_drive_type(Arc::new(|_| DRIVE_FIXED))
    };

    // 1. Orphaned task still missing -> switched off.
    let m1 = MockCommandRunner::new();
    m1.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    m1.add_response("Schedule.Service", line("Ready"));
    let mod1 = fixed_mod(&m1);
    let found = mod1.scan(None).await.unwrap();
    assert!(found.iter().any(|i| i.id == issue_id));
    mod1.fix(&issue_id, None).await.unwrap();
    assert_eq!(count_toggles(&m1, "$task.Enabled = $false"), 1);

    // 2. Program reinstalled between scan and repair -> left on.
    let m2 = MockCommandRunner::new();
    m2.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    m2.add_response("Schedule.Service", line("Ready"));
    let mod2 = fixed_mod(&m2);
    mod2.scan(None).await.unwrap();
    std::fs::write(&program, b"back").unwrap();
    mod2.fix(&issue_id, None).await.unwrap();
    assert!(!ran_any_toggle(&m2));
    std::fs::remove_file(&program).unwrap();

    // 3 & 4. Already disabled or unregistered since scan -> left alone.
    for (case, recheck_out) in [
        ("disabled_since_scan", line("Disabled")),
        ("unregistered_since_scan", CmdOutput::ok("")),
    ] {
        let m = MockCommandRunner::new();
        m.add_response("$task.Enabled = $false", CmdOutput::ok(""));
        m.add_response("GetTask('Updater')", recheck_out);
        m.add_response("Schedule.Service", line("Ready"));
        let tm = fixed_mod(&m);
        tm.scan(None).await.unwrap();
        tm.fix(&issue_id, None).await.unwrap();
        assert!(!ran_any_toggle(&m), "{case}");
    }

    // 5. Failing task that succeeded (0) on re-check -> left on.
    let mf = MockCommandRunner::new();
    mf.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    mf.add_response(
        "GetTask('Flaky Sync')",
        CmdOutput::ok(format!(r"\Vendor\|Flaky Sync|Ready|0|0|{}", live_exe())),
    );
    mf.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor\|Flaky Sync|Ready|2147942402|3|{}",
            live_exe()
        )]),
    );
    let modf = ScheduledTasksModule::with_runner(Arc::new(mf.clone()));
    let issues = modf.scan(None).await.unwrap();
    modf.fix(&issues[0].id, None).await.unwrap();
    assert!(!ran_any_toggle(&mf));
}

#[tokio::test]
async fn com_scripts_parse_and_refused_disable_or_com_errors_fail_closed() {
    // 1. A protected task stays protected: refused disable returns Err, never uses takeown/icacls.
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
    let protected = task_ref(r"\Microsoft\Windows\UpdateOrchestrator\", "USO_UxBroker");
    assert!(module.disable_task(&protected).await.is_err());
    let executed_script = mock.executed().remove(0);
    assert!(
        !has_token_ci(&executed_script, "takeown") && !has_token_ci(&executed_script, "icacls")
    );
    assert_eq!(
        crate::utils::cmd::powershell_parse_errors(&executed_script).await,
        0
    );

    // 2. All COM scripts parse cleanly regardless of hostile characters in path/name.
    let tricky = task_ref(r"\Microsoft\Windows\It's [here]\", "Task [1] (1) $x; `n");
    for script in [
        TASK_INVENTORY_SCRIPT.to_string(),
        ScheduledTasksModule::single_task_script(&tricky),
        ScheduledTasksModule::disable_script(&tricky),
        ScheduledTasksModule::enable_script(&tricky),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "{script}"
        );
    }

    // 3. single_task_script only treats FileNotFound/DirectoryNotFound as missing and fails closed
    //    on other COM/RPC errors (never a blanket `catch { exit 0 }`).
    let single = ScheduledTasksModule::single_task_script(&task_ref(r"\Vendor\", "ProtectedTask"));
    assert!(single.starts_with("$ErrorActionPreference = 'Stop';"));
    assert!(
        !single
            .split("catch")
            .skip(1)
            .any(|after| after.trim_start().starts_with("{ exit 0 }")),
        "blanket catch {{ exit 0 }} swallows E_ACCESSDENIED and COM/RPC errors: {single}"
    );
    let tokens: Vec<&str> = single
        .split(|c: char| c.is_whitespace() || c == ';' || c == '(' || c == ')')
        .collect();
    for required in [
        "[System.IO.FileNotFoundException]",
        "[System.IO.DirectoryNotFoundException]",
        "-2147024894",
        "-2147024893",
    ] {
        assert!(tokens.contains(&required), "missing {required} in {single}");
    }
    assert!(
        single
            .split(';')
            .map(str::trim)
            .any(|c| c == "[Console]::Error.WriteLine($e.Message)"),
        "{single}"
    );
}

#[tokio::test]
async fn com_access_or_rpc_errors_during_recheck_return_err_across_all_repair_paths() {
    let failures = [
        CmdOutput::failed(1, "Access is denied. (0x80070005)"),
        CmdOutput::with_output(
            1,
            "WARNING: stray stdout",
            "The RPC server is unavailable. (0x800706BA)",
        ),
    ];

    for failure in failures {
        // 1 & 2. Orphaned and failing task re-check paths.
        for (case, inv_line) in [
            (
                "orphaned",
                format!(r"\Vendor\|Orphan|Ready|0|0|{MISSING_EXE}"),
            ),
            (
                "failing",
                format!(r"\Vendor\|Flaky|Ready|2147942402|2|{}", live_exe()),
            ),
        ] {
            let mock = MockCommandRunner::new();
            mock.add_response("$folders.Enqueue", inventory(vec![inv_line]));
            mock.add_response("$t = $service.GetFolder", failure.clone());
            let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
            let issues = module.scan(None).await.unwrap();
            assert!(module.fix(&issues[0].id, None).await.is_err(), "{case}");
            assert!(!ran_any_toggle(&mock), "{case}");
        }

        // 3. Re-enable path (`switch_back_on`).
        let (module, mock, _dir) =
            module_with_history("reenable_com_err", vec![secure_boot_update("Disabled")]);
        mock.add_response_after(
            "$folders.Enqueue",
            "$t = $service.GetFolder",
            failure.clone(),
        );
        let issues = module.scan(None).await.unwrap();
        assert!(module.fix(&issues[0].id, None).await.is_err());
        assert!(!ran_any_toggle(&mock));
    }
}

// ============================================================================
// Audit-Log History & Re-Enable Safety Guards
// ============================================================================

#[test]
fn the_real_history_names_every_task_winmedic_switched_off() {
    let dir = log_dir("history_real", SWITCHED_OFF_HISTORY);
    let entries = logger(dir.path()).history_mentioning(TASK_MESSAGE_START);
    assert_eq!(entries.len(), 24);
    let off = switched_off_by_winmedic(&entries);
    assert_eq!(off.len(), 19, "{off:?}");
    let day = |task: &str| off.get(&task.to_lowercase()).map(String::as_str);

    for (task, expected_day) in [
        (SECURE_BOOT_UPDATE, Some("2026-08-22")),
        (
            r"\Microsoft\Windows\Time Synchronization\SynchronizeTime",
            Some("2026-08-22"),
        ),
        (r"\CreateExplorerShellUnelevatedTask", Some("2026-08-22")),
        (r"\Microsoft\Windows\WDI\ResolutionHost", Some("2026-09-06")),
        // Switched off four times: the last time counts.
        (
            r"\Microsoft\Office\Office Startup Maintenance",
            Some("2026-10-09"),
        ),
        (r"\Microsoft\Windows\Defrag\ScheduledDefrag", None),
    ] {
        assert_eq!(day(task), expected_day, "{task}");
    }
}

#[test]
fn only_a_repair_that_succeeded_and_was_not_taken_back_counts() {
    let off = format!("{TASK_MESSAGE_START}\\A\\Task{SWITCHED_OFF_MESSAGE_END}");
    let on = format!("{TASK_MESSAGE_START}\\A\\Task{SWITCHED_ON_MESSAGE_END}");
    let fix = |details: &str| entry("FIX", "scheduled_tasks", "SUCCESS", details);

    for (case, entries, expect_off) in [
        ("fix_success", vec![fix(&off)], true),
        (
            "dryrun_ignored",
            vec![entry("DRYRUN", "scheduled_tasks", "SUCCESS", &off)],
            false,
        ),
        (
            "failed_ignored",
            vec![entry("FIX", "scheduled_tasks", "FAILED", &off)],
            false,
        ),
        (
            "other_module_ignored",
            vec![entry("FIX", "registry_startup", "SUCCESS", &off)],
            false,
        ),
        ("switched_back_on", vec![fix(&off), fix(&on)], false),
        (
            "switched_off_again",
            vec![fix(&off), fix(&on), fix(&off)],
            true,
        ),
    ] {
        assert_eq!(
            switched_off_by_winmedic(&entries).contains_key(r"\a\task"),
            expect_off,
            "{case}"
        );
    }

    // A task name with an embedded apostrophe is read whole.
    let quoted = format!("{TASK_MESSAGE_START}\\A\\It's{SWITCHED_OFF_MESSAGE_END}");
    assert!(switched_off_by_winmedic(&[fix(&quoted)]).contains_key(r"\a\it's"));
}

#[tokio::test]
async fn windows_task_switched_off_by_winmedic_scan_and_filters() {
    // 1. Disabled Windows task that WinMedic switched off -> offered for re-enable.
    let (module, _mock, _dir) =
        module_with_history("reenable_scan", vec![secure_boot_update("Disabled")]);
    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    let issue = &issues[0];
    assert!(issue.id.starts_with("sched_reenable_"), "{}", issue.id);
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.is_selected && !issue.advice_only);
    assert_eq!(issue.fix_steps.len(), 1);
    assert!(
        issue
            .technical_details
            .lines()
            .any(|l| l == "Switched off by WinMedic: 2026-08-22 (audit log)"),
        "{}",
        issue.technical_details
    );

    // 2. Unlogged Windows task, already-Ready task, and non-Windows task are left alone.
    let (others_mod, _m2, _d2) = module_with_history(
        "reenable_others",
        vec![
            r"\Microsoft\Windows\Defrag\|ScheduledDefrag|Disabled|0|0|".to_string(),
            secure_boot_update("Ready"),
            format!(
                r"\GoogleUserPEH\|RunPlatformExperienceHelper_Daily|Disabled|2147942402|84|{MISSING_EXE}"
            ),
        ],
    );
    assert!(others_mod.scan(None).await.unwrap().is_empty());

    // 3. Logged Windows task whose program does not exist is not offered (logged instead).
    let (missing_mod, _m3, _d3) = module_with_history(
        "reenable_missing",
        vec![format!(
            r"\Microsoft\Windows\Location\|Notifications|Disabled|2147942402|0|{MISSING_EXE}"
        )],
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    assert!(missing_mod.scan(Some(tx)).await.unwrap().is_empty());
    let mut logs = Vec::new();
    while let Ok(p) = rx.try_recv() {
        logs.extend(p.log_message);
    }
    assert!(logs.iter().any(|l| has_token_ci(l, "Notifications")));

    // 4. Without an audit log, nothing is offered and switched_off() is empty.
    let no_log_mod = module_with(vec![secure_boot_update("Disabled")]);
    assert!(no_log_mod.scan(None).await.unwrap().is_empty());
    assert!(no_log_mod.switched_off().await.is_empty());
}

#[tokio::test]
async fn reenable_fix_verifies_log_clears_after_success_and_guards_unlogged_tasks() {
    let sb_task = task_ref(r"\Microsoft\Windows\PI\", "Secure-Boot-Update");
    let expected_enable = ScheduledTasksModule::enable_script(&sb_task);

    // 1. Happy path: enables via exact COM script, audit-log entry clears future scans & fixes.
    let (module, mock, dir) =
        module_with_history("reenable_fix", vec![secure_boot_update("Disabled")]);
    mock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    let issues = module.scan(None).await.unwrap();
    let message = module.fix(&issues[0].id, None).await.unwrap();
    assert_eq!(
        message,
        format!("{TASK_MESSAGE_START}{SECURE_BOOT_UPDATE}{SWITCHED_ON_MESSAGE_END}")
    );
    assert!(ran_script(&mock, &expected_enable));
    assert_eq!(count_toggles(&mock, "$task.Enabled = $true"), 1);

    logger(dir.path()).log(
        "FIX",
        "scheduled_tasks",
        &issues[0].title,
        "SUCCESS",
        &message,
    );
    assert!(module.scan(None).await.unwrap().is_empty());
    assert!(module.fix(&issues[0].id, None).await.is_err());
    assert_eq!(count_toggles(&mock, "$task.Enabled = $true"), 1);

    // 2. Unlogged Windows task and non-Windows task are never enabled.
    let (guard_mod, guard_mock, _d2) = module_with_history(
        "reenable_guard",
        vec![
            r"\Microsoft\Windows\Defrag\|ScheduledDefrag|Disabled|0|0|".to_string(),
            format!(
                r"\GoogleUserPEH\|RunPlatformExperienceHelper_Daily|Disabled|2147942402|84|{MISSING_EXE}"
            ),
        ],
    );
    guard_mock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    for task in [
        r"\Microsoft\Windows\Defrag\ScheduledDefrag",
        r"\GoogleUserPEH\RunPlatformExperienceHelper_Daily",
    ] {
        let id = ScheduledTasksModule::issue_id("sched_reenable", task);
        assert!(guard_mod.fix(&id, None).await.is_err(), "{task}");
    }
    assert!(!ran_any_toggle(&guard_mock));

    // 3. Task already Ready since scan -> Ok without toggling; task gone -> Err without toggling.
    let (settled_mod, settled_mock, _d3) =
        module_with_history("reenable_settled", vec![secure_boot_update("Disabled")]);
    let sb_id = settled_mod.scan(None).await.unwrap()[0].id.clone();
    settled_mock.add_response_after(
        "$folders.Enqueue",
        "$t = $service.GetFolder",
        inventory(vec![secure_boot_update("Ready")]),
    );
    assert!(settled_mod.fix(&sb_id, None).await.is_ok());
    assert!(!ran_any_toggle(&settled_mock));

    let (gone_mod, gone_mock, _d4) = module_with_history("reenable_gone", Vec::new());
    assert!(gone_mod.fix(&sb_id, None).await.is_err());
    assert!(!ran_any_toggle(&gone_mock));

    // 4. Enable swallowed (still Disabled) or refused (Access denied) returns Err.
    for (case, answer) in [
        (
            "swallowed_disabled",
            CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
        ),
        ("access_denied", CmdOutput::failed(1, "Access is denied.")),
    ] {
        let (m, mock, _dir) =
            module_with_history("reenable_refused", vec![secure_boot_update("Disabled")]);
        mock.add_response("$task.Enabled = $true", answer);
        let issues = m.scan(None).await.unwrap();
        assert!(m.fix(&issues[0].id, None).await.is_err(), "{case}");
    }
}
