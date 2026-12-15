use super::*;
use crate::utils::cmd::{CmdOutput, MockCommandRunner};
use crate::utils::system_info::DRIVE_FIXED;
use crate::utils::test_tmp::TempDir;

/// A target that is absolute and definitely gone, in a directory no test
/// machine has.
const MISSING_EXE: &str = r"C:\Program Files\WinMedicDeletedVendor\ghost.exe";

/// A target that certainly exists while the test runs: the test binary.
///
/// Preferred over a system path like `C:\Windows\system32\cmd.exe`, which
/// assumes both the drive letter and the Windows directory.
fn live_exe() -> String {
    std::env::current_exe()
        .expect("the test binary has a path")
        .to_string_lossy()
        .into_owned()
}

fn inventory(lines: Vec<String>) -> CmdOutput {
    CmdOutput::ok(lines.join("\r\n"))
}

/// What `GetDriveTypeW` reports for the test PC's drives, whatever the
/// machine running the tests has: C: is its disk, E: a USB stick, Z: a
/// mapped share, and no other letter is in use.
fn drives(letter: char) -> u32 {
    match letter {
        'C' => DRIVE_FIXED,
        'E' => 2,
        'Z' => 4,
        _ => 1,
    }
}

fn module_with(lines: Vec<String>) -> ScheduledTasksModule {
    let mock = MockCommandRunner::new();
    mock.add_response("Schedule.Service", inventory(lines));
    ScheduledTasksModule::with_runner(Arc::new(mock))
}

#[test]
fn a_line_keeps_a_pipe_inside_the_program_path() {
    // The program path is the last field, so anything after the fifth
    // separator belongs to it.
    let line = r"\Vendor\|Backup|Ready|0|0|C:\Tools\odd|name.exe";
    let task = ScheduledTasksModule::parse_task_line(line).unwrap();

    assert_eq!(task.path, r"\Vendor\");
    assert_eq!(task.name, "Backup");
    assert_eq!(task.execute, r"C:\Tools\odd|name.exe");
}

#[test]
fn a_line_missing_fields_is_skipped_rather_than_guessed_at() {
    assert!(ScheduledTasksModule::parse_task_line(r"\Vendor\|Backup|Ready").is_none());
    assert!(ScheduledTasksModule::parse_task_line("").is_none());
    assert!(ScheduledTasksModule::parse_task_line("   ").is_none());
}

#[test]
fn an_unreadable_task_info_leaves_the_numbers_unset_instead_of_zero() {
    // `Get-ScheduledTaskInfo` failing renders as empty fields. Parsing
    // those as 0 would read as "last run succeeded".
    let task =
        ScheduledTasksModule::parse_task_line(r"\Vendor\|Backup|Ready|||C:\Tools\b.exe").unwrap();

    assert_eq!(task.last_result, None);
    assert!(!task.last_run_failed());
}

#[test]
fn status_codes_are_not_mistaken_for_failed_runs() {
    for benign in BENIGN_TASK_RESULTS {
        let line = format!(r"\V\|T|Ready|{}|0|C:\t.exe", benign);
        let task = ScheduledTasksModule::parse_task_line(&line).unwrap();
        assert!(!task.last_run_failed(), "0x{:X} must not count", benign);
    }

    // 0x80070002 — the file was not found.
    let task = ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|2147942402|0|C:\t.exe").unwrap();
    assert!(task.last_run_failed());
}

/// #258: the lines the inventory printed for these tasks on the
/// development PC on 2026-11-12. Neither result is a failure.
#[test]
fn results_that_report_no_failure_are_not_failed_runs() {
    for line in [
        // 0x40010004, Explorer's own task: informational.
        r"\|CreateExplorerShellUnelevatedTask|Ready|1073807364|0|C:\WINDOWS\explorer.exe",
        // 0x10000000 from a COM handler: an HRESULT without the failure bit.
        r"\Microsoft\Windows\BrokerInfrastructure\|BgTaskRegistrationMaintenanceTask|Ready|268435456|0|",
    ] {
        let task = ScheduledTasksModule::parse_task_line(line).unwrap();
        assert!(!task.last_run_failed(), "{line}");
    }
    // Informational from a COM handler too (WDI\ResolutionHost in the issue).
    let task = ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|1073807364|0|").unwrap();
    assert!(!task.last_run_failed());

    // A COM handler that failed says so with the failure bit:
    // 0x80070005, access denied.
    let task = ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|2147942405|0|").unwrap();
    assert!(task.last_run_failed());
    // A program's exit code is its own: 0x10000000 from one is no HRESULT.
    let task = ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|268435456|0|C:\t.exe").unwrap();
    assert!(task.last_run_failed());
    // And an exit code of 1 still is a failed run.
    let task = ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|1|0|C:\t.exe").unwrap();
    assert!(task.last_run_failed());
}

#[test]
fn a_service_already_running_is_a_success_only_for_sc() {
    for program in [
        r"%windir%\system32\sc.exe",
        r"C:\WINDOWS\System32\SC.EXE",
        r#""C:\Windows\System32\sc.exe""#,
        "sc.exe",
    ] {
        let line = format!(r"\V\|T|Ready|1056|0|{}", program);
        let task = ScheduledTasksModule::parse_task_line(&line).unwrap();
        assert!(!task.last_run_failed(), "{program}");
    }

    // Any other program decides itself what 1056 means.
    let task =
        ScheduledTasksModule::parse_task_line(r"\V\|T|Ready|1056|0|C:\Tools\desc.exe").unwrap();
    assert!(task.last_run_failed());
}

#[test]
fn windows_own_tasks_are_told_by_their_folder() {
    for (path, name) in [
        (
            r"\Microsoft\Windows\Time Synchronization\",
            "SynchronizeTime",
        ),
        (r"\microsoft\windows\DiskCleanup\", "SilentCleanup"),
        (r"\", "CreateExplorerShellUnelevatedTask"),
    ] {
        assert_eq!(
            TaskOwner::of(path, name),
            TaskOwner::Windows,
            "{path}{name}"
        );
    }
    assert_eq!(
        TaskOwner::of(r"\Microsoft\Office\", "Office Feature Updates"),
        TaskOwner::Office
    );
    for (path, name) in [
        (r"\Microsoft\WindowsUpdateLookalike\", "Task"),
        (r"\", "Vendor Updater"),
        (r"\Vendor\Microsoft\Windows\", "Task"),
        (r"\", ""),
    ] {
        assert_eq!(TaskOwner::of(path, name), TaskOwner::Other, "{path}{name}");
    }
}

#[test]
fn an_unset_variable_is_left_standing_rather_than_collapsed() {
    let raw = r"%WinMedicUnsetTestVar%\tool.exe";
    let expanded = ScheduledTasksModule::expand_env_vars(raw);

    assert_eq!(expanded, raw, "an unset variable must survive verbatim");
    // Which is what keeps it out of the orphan check.
    assert!(ScheduledTasksModule::missing_target(raw, &drives).is_none());
}

#[test]
fn mid_path_percent_vars_and_extensionless_executables_are_not_false_positives() {
    let fixed = |_: char| DRIVE_FIXED;

    // Mid-path unexpanded variable after a fixed drive root must bail out.
    assert_eq!(
        ScheduledTasksModule::missing_target(
            r"C:\Users\%USERNAME%\AppData\Local\App\tool.exe",
            &fixed
        ),
        None
    );

    // Extensionless system binary like `%SystemRoot%\System32\sc`.
    assert_eq!(
        ScheduledTasksModule::missing_target(r"%SystemRoot%\System32\cmd", &fixed),
        None
    );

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

    // Extensionless target where none of the candidates exist is still flagged.
    let missing_stem = tmp.join("no_such_task_binary");
    assert!(
        ScheduledTasksModule::missing_target(&missing_stem.to_string_lossy(), &fixed).is_some()
    );
}

#[test]
fn a_set_variable_is_expanded() {
    // SystemRoot is present on every Windows host and on the CI runner.
    if let Ok(root) = std::env::var("SystemRoot") {
        let expanded = ScheduledTasksModule::expand_env_vars(r"%SystemRoot%\system32\x.exe");
        assert_eq!(expanded, format!(r"{}\system32\x.exe", root));
    }
}

/// #268. A per-user variable would be expanded as the account WinMedic
/// runs elevated as, not as the one the task belongs to.
#[test]
fn a_variable_of_one_account_is_left_standing() {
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
    // The same for every account: still judged.
    assert!(
        ScheduledTasksModule::missing_target(
            r"%ProgramData%\WinMedicNoSuchVendor\ghost.exe",
            &drives
        )
        .is_some()
    );
    assert!(
        ScheduledTasksModule::missing_target(r"%windir%\WinMedicNoSuchVendor\ghost.exe", &drives)
            .is_some()
    );
}

/// #268. "Not found" is the only answer that proves a program is gone.
/// `?` cannot be in a file name, so Windows answers with another error,
/// as it does for a volume that is locked or damaged.
#[test]
fn a_path_windows_cannot_look_at_is_not_a_deleted_program() {
    let root = crate::utils::cmd::windows_root();
    let unreadable = format!(r"{}\a?b.exe", root.display());
    assert!(std::path::Path::new(&unreadable).try_exists().is_err());
    assert!(ScheduledTasksModule::missing_target(&unreadable, &drives).is_none());
}

#[test]
fn a_lone_percent_sign_does_not_swallow_the_path() {
    assert_eq!(
        ScheduledTasksModule::expand_env_vars(r"C:\100%\tool.exe"),
        r"C:\100%\tool.exe"
    );
}

#[test]
fn only_a_provably_missing_absolute_path_counts_as_orphaned() {
    // Resolved through PATH by Task Scheduler, not by this module.
    assert!(ScheduledTasksModule::missing_target("powershell.exe", &drives).is_none());
    // Relative to the task's working directory, which is not read.
    assert!(ScheduledTasksModule::missing_target(r"..\tools\run.bat", &drives).is_none());
    assert!(ScheduledTasksModule::missing_target("", &drives).is_none());
    assert!(ScheduledTasksModule::missing_target("   ", &drives).is_none());
    // A file that does exist on every Windows host.
    let real = crate::utils::cmd::windows_root().join(r"system32\cmd.exe");
    assert!(ScheduledTasksModule::missing_target(&real.to_string_lossy(), &drives).is_none());
    // Absolute, quoted, and gone.
    assert!(ScheduledTasksModule::missing_target(MISSING_EXE, &drives).is_some());
    assert!(
        ScheduledTasksModule::missing_target(&format!("\"{}\"", MISSING_EXE), &drives).is_some()
    );
}

/// #216: WinMedic runs elevated and does not see the drives the user
/// mapped; a USB disk may be unplugged and a share may not answer. Only
/// on a fixed drive of this PC does a missing program prove it is gone.
#[test]
fn only_a_program_missing_from_a_fixed_drive_counts_as_orphaned() {
    for elsewhere in [
        r"Z:\Tools\backup.exe",
        r"E:\Backup\run.exe",
        r"Y:\Gone\tool.exe",
        r"\\winmedic.invalid\share\tool.exe",
        r"\\?\UNC\winmedic.invalid\share\tool.exe",
    ] {
        assert!(
            ScheduledTasksModule::missing_target(elsewhere, &drives).is_none(),
            "{elsewhere}"
        );
    }
    assert!(
        ScheduledTasksModule::missing_target(&format!(r"\\?\{MISSING_EXE}"), &drives).is_some()
    );
}

#[tokio::test]
async fn a_task_on_a_mapped_drive_is_left_alone() {
    let module = module_with(vec![
        r"\Vendor\|Nightly Backup|Ready|0|0|Z:\Tools\backup.exe".to_string(),
    ])
    .with_drive_type(Arc::new(drives));

    assert!(module.scan(None).await.unwrap().is_empty());
}

#[test]
fn two_tasks_differing_only_in_punctuation_get_different_ids() {
    let a = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Nightly Backup");
    let b = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Nightly-Backup");

    assert_ne!(a, b, "the hash suffix must separate them");
    assert!(a.starts_with("sched_orphaned_"));
    // Still readable in the issue list.
    assert!(a.contains("nightly_backup"));
}

#[test]
fn an_id_stays_stable_for_the_same_task() {
    let full = r"\Microsoft\Windows\Foo\Bar";
    assert_eq!(
        ScheduledTasksModule::issue_id("sched_failing", full),
        ScheduledTasksModule::issue_id("sched_failing", full)
    );
}

#[tokio::test]
async fn a_task_pointing_at_a_deleted_program_is_reported() {
    let module = module_with(vec![
        format!(r"\Vendor\|Ghost Updater|Ready|0|0|{}", MISSING_EXE),
        format!(r"\Microsoft\Windows\|Healthy|Ready|0|0|{}", live_exe()),
    ]);

    let issues = module.scan(None).await.unwrap();

    let orphan = issues
        .iter()
        .find(|i| i.id.starts_with("sched_orphaned_"))
        .expect("the orphaned task must be reported");
    assert_eq!(orphan.severity, Severity::Warning);
    assert_eq!(orphan.risk_score, RiskScore::Medium);
    assert_eq!(orphan.benefit, Some(RepairBenefit::Leftovers));
    assert_eq!(orphan.pace, Some(RepairPace::Quick));
    assert!(orphan.is_selected, "a dead target is not a judgement call");
    assert!(orphan.title.contains("Ghost Updater"));
    assert!(orphan.fix_steps[0].contains("Disable"));
    // Nothing is destroyed, so nothing may claim to delete.
    assert!(!orphan.recommended_fix.to_lowercase().contains("delete "));

    assert_eq!(
        issues.len(),
        1,
        "the task with a live target must not be reported"
    );
}

#[tokio::test]
async fn a_failing_task_is_reported_but_never_auto_fixed() {
    let module = module_with(vec![format!(
        r"\Vendor\|Flaky Sync|Ready|2147942402|3|{}",
        live_exe()
    )]);

    let issues = module.scan(None).await.unwrap();
    let failing = issues
        .iter()
        .find(|i| i.id.starts_with("sched_failing_"))
        .expect("the failing task must be reported");

    assert!(
        !failing.is_selected,
        "--auto-fix must not switch off a task on its own"
    );
    assert_eq!(failing.benefit, None);
    assert_eq!(failing.pace, Some(RepairPace::Quick));
    assert_eq!(
        failing.severity,
        Severity::Warning,
        "missed runs escalate it"
    );
    assert!(failing.title.contains("0x80070002"));
    assert!(failing.technical_details.contains("NumberOfMissedRuns: 3"));
    // Its software may register it again; nothing promises it stays off.
    assert!(
        !failing
            .recommended_fix
            .contains("stops the recurring failure")
    );
}

#[tokio::test]
async fn a_dead_target_is_reported_once_even_when_its_last_run_also_failed() {
    let module = module_with(vec![format!(
        r"\Vendor\|Ghost|Ready|2147942402|2|{}",
        MISSING_EXE
    )]);

    let issues = module.scan(None).await.unwrap();

    assert_eq!(issues.len(), 1, "the two checks must not both fire");
    assert!(issues[0].id.starts_with("sched_orphaned_"));
}

#[tokio::test]
async fn a_healthy_machine_produces_no_findings() {
    let module = module_with(vec![
        format!(r"\Microsoft\Windows\|A|Ready|0|0|{}", live_exe()),
        r"\Microsoft\Windows\|B|Ready|267011|0|powershell.exe".to_string(),
        r"\Microsoft\Windows\|C|Disabled|267010|0|".to_string(),
    ]);

    assert!(module.scan(None).await.unwrap().is_empty());
}

/// #172. Windows registers SynchronizeTime with the program
/// `%windir%\system32\sc.exe` and the arguments `start w32time
/// task_started`; the inventory reads the program. 1056 (0x420) was its
/// last result on the development PC, whose time service ran already.
#[tokio::test]
async fn synchronize_time_finding_the_time_service_running_is_not_reported() {
    let module = module_with(vec![
        r"\Microsoft\Windows\Time Synchronization\|SynchronizeTime|Ready|1056|0|%windir%\system32\sc.exe"
            .to_string(),
    ]);

    assert!(module.scan(None).await.unwrap().is_empty());
}

/// #172. StorageSense with its last result from the development PC,
/// 0x80040154, and no program: the inventory reads none for a task whose
/// action is a COM handler.
#[tokio::test]
async fn a_failing_windows_task_is_no_finding_and_never_switched_off() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![
            r"\Microsoft\Windows\DiskFootprint\|StorageSense|Ready|2147746132|0|".to_string(),
        ]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));

    // #259: nothing to repair and nothing the user could do, so it is
    // no finding; the scan's log names it.
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let issues = module.scan(Some(tx)).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    let mut log = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        log.extend(progress.log_message);
    }
    assert!(
        log.iter().any(|line| line.contains(
            r"'\Microsoft\Windows\DiskFootprint\StorageSense', a task of Windows itself, ended its last run with 0x80040154"
        )),
        "{log:?}"
    );
    assert!(
        log.iter().any(|line| line.contains(
            "0 with a failed last run, 1 of Windows' or Office's own with a failed last run (not reported)"
        )),
        "{log:?}"
    );

    // Not even a finding ticked by an older WinMedic switches it off.
    let id = ScheduledTasksModule::issue_id(
        "sched_failing",
        r"\Microsoft\Windows\DiskFootprint\StorageSense",
    );
    let err = module.fix(&id, None).await.unwrap_err();
    assert!(err.contains("Windows' own tasks"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $false"))
    );
}

#[tokio::test]
async fn explorers_own_task_in_the_root_folder_is_advice() {
    // CreateExplorerShellUnelevatedTask with its last result from the
    // development PC, 0x40010004: informational, so no finding (#258).
    let module = module_with(vec![format!(
        r"\|CreateExplorerShellUnelevatedTask|Ready|1073807364|0|{}",
        live_exe()
    )]);
    assert!(module.scan(None).await.unwrap().is_empty());

    // With a run that did fail it is Windows' own task, not a task of
    // the user's to switch off: no finding either (#259).
    let module = module_with(vec![format!(
        r"\|CreateExplorerShellUnelevatedTask|Ready|1|0|{}",
        live_exe()
    )]);
    assert!(module.scan(None).await.unwrap().is_empty());
    // The same result on somebody else's task in the root folder is one.
    let module = module_with(vec![format!(r"\|Some Updater|Ready|1|0|{}", live_exe())]);
    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(!issues[0].advice_only);
}

#[tokio::test]
async fn a_windows_task_whose_program_is_gone_is_advice() {
    let module = module_with(vec![format!(
        r"\Microsoft\Windows\Example\|Ghost|Ready|0|0|{}",
        MISSING_EXE
    )]);

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].id.starts_with("sched_orphaned_"));
    assert!(issues[0].advice_only && !issues[0].is_selected);
    assert!(issues[0].fix_steps.is_empty());
}

#[tokio::test]
async fn retired_update_orchestrator_mus_notification_tasks_are_not_findings() {
    let missing_mus = r"C:\WinMedicDoesNotExist\MusNotification.exe";
    let module = module_with(vec![
        format!(
            r"\Microsoft\Windows\UpdateOrchestrator\|USO_UxBroker|Ready|2147942402|1|{missing_mus}"
        ),
        format!(r"\Microsoft\Windows\UpdateOrchestrator\|Reboot_AC|Ready|0|0|{missing_mus}"),
        format!(
            r"\microsoft\windows\updateorchestrator\|MusUx_LogonUpdateResults|Ready|0|0|{missing_mus}"
        ),
    ]);

    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let issues = module.scan(Some(tx)).await.unwrap();
    assert!(
        issues.is_empty(),
        "retired MusNotification tasks must not be raised as findings: {issues:?}"
    );

    let mut log_lines = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        if let Some(detail) = progress.log_message {
            log_lines.push(detail);
        }
    }
    assert!(
        log_lines.iter().any(|line| {
            line.contains("Not a finding:")
                && line.contains("USO_UxBroker")
                && line.contains("retired Windows component")
        }),
        "expected progress log noting retired Windows component, got: {log_lines:?}"
    );
}

#[tokio::test]
async fn non_mus_notification_or_non_windows_tasks_remain_findings() {
    let missing_mus = r"C:\WinMedicDoesNotExist\MusNotification.exe";
    let missing_uso = r"C:\WinMedicDoesNotExist\usoclient.exe";
    let module = module_with(vec![
        // Another binary under UpdateOrchestrator: still Windows advice.
        format!(r"\Microsoft\Windows\UpdateOrchestrator\|USO_Core|Ready|0|0|{missing_uso}"),
        // Third-party task pointing at MusNotification.exe: still a repairable orphan.
        format!(r"\Vendor\|FakeUxBroker|Ready|0|0|{missing_mus}"),
    ]);

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 2, "{issues:?}");

    let uso = issues
        .iter()
        .find(|i| i.title.contains("USO_Core"))
        .expect("missing non-retired UpdateOrchestrator binary must still be reported");
    assert!(uso.advice_only && !uso.is_selected);

    let vendor = issues
        .iter()
        .find(|i| i.title.contains("FakeUxBroker"))
        .expect("non-Windows task targeting MusNotification.exe must still be reported");
    assert!(!vendor.advice_only);
}

/// #171. "Office Feature Updates" with its last result from the
/// development PC, 0x800710E0, after an Office update had switched it
/// back on.
#[tokio::test]
async fn a_failing_office_task_is_no_finding_since_office_switches_it_back_on() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Microsoft\Office\|Office Feature Updates|Ready|2147946720|0|{}",
            live_exe()
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));

    // #259: no finding. One an older WinMedic saved, and ticked, still
    // does not switch the task off.
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");

    let id = ScheduledTasksModule::issue_id(
        "sched_failing",
        r"\Microsoft\Office\Office Feature Updates",
    );
    let err = module.fix(&id, None).await.unwrap_err();
    assert!(err.contains("next update"), "{err}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $false"))
    );
}

/// Switched off, it stays a leftover: nothing registers it again once
/// Office is gone.
#[tokio::test]
async fn an_office_task_whose_program_is_gone_can_still_be_switched_off() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Microsoft\Office\|Office Feature Updates|Ready|0|0|{}",
            MISSING_EXE
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock));

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].id.starts_with("sched_orphaned_"));
    assert!(!issues[0].advice_only);
    assert!(module.fix(&issues[0].id, None).await.is_ok());
}

#[tokio::test]
async fn the_fix_disables_literally_via_com_api_even_with_brackets() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor [1]\|Ghost [Updater]|Ready|0|0|{}",
            MISSING_EXE
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));

    let issues = module.scan(None).await.unwrap();
    let result = module.fix(&issues[0].id, None).await.unwrap();

    assert!(result.contains("Ghost [Updater]"));
    let disable = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("$task.Enabled = $false"))
        .expect("the fix must issue the COM disable script");
    assert!(!disable.contains("Disable-ScheduledTask"), "{disable}");
    assert!(disable.contains(r"GetFolder('\Vendor [1]')"), "{disable}");
    assert!(disable.contains("GetTask('Ghost [Updater]')"), "{disable}");

    // Single-task lookup in `task_now` must NOT dump the whole inventory queue.
    let single_query = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("GetTask('Ghost [Updater]')") && !c.contains("$task.Enabled ="))
        .expect("task_now should query only the single target task via COM");
    assert!(!single_query.contains("$folders.Enqueue"), "{single_query}");
}

#[tokio::test]
async fn a_task_name_cannot_break_out_of_the_powershell_string() {
    let hostile = r"Evil'; Remove-Item -Recurse C:\Windows; '";
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor\|{}|Ready|0|0|{}",
            hostile, MISSING_EXE
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));

    let issues = module.scan(None).await.unwrap();
    module.fix(&issues[0].id, None).await.unwrap();

    let disable = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("$task.Enabled = $false"))
        .unwrap();
    // Every embedded quote is doubled, so the name never stops being data.
    assert!(disable.contains(r"'Evil''; Remove-Item -Recurse C:\Windows; '''"));
}

#[tokio::test]
async fn a_task_that_was_already_disabled_is_not_reported_again() {
    // Exactly the state `fix` leaves a task in. Re-reporting it here is what
    // made repaired findings come back on every scan.
    let module = module_with(vec![
        format!(r"\Vendor\|Ghost Updater|Disabled|0|0|{}", MISSING_EXE),
        format!(r"\Vendor\|Flaky Sync|Disabled|2147942402|3|{}", live_exe()),
    ]);

    assert!(
        module.scan(None).await.unwrap().is_empty(),
        "a disabled task fires on no trigger - neither check has anything left to report"
    );
}

#[tokio::test]
async fn the_same_task_stops_being_reported_once_it_is_disabled() {
    let before = module_with(vec![format!(
        r"\Vendor\|Ghost Updater|Ready|0|0|{}",
        MISSING_EXE
    )]);
    assert_eq!(before.scan(None).await.unwrap().len(), 1);

    // The identical inventory line as the system reports it after a repair.
    let after = module_with(vec![format!(
        r"\Vendor\|Ghost Updater|Disabled|0|0|{}",
        MISSING_EXE
    )]);
    assert!(after.scan(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_disable_windows_swallows_is_reported_as_a_failure() {
    let mock = MockCommandRunner::new();
    // Exit code zero, but the task is still armed - what a TrustedInstaller
    // owned task such as the UpdateOrchestrator brokers does.
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor\|Ghost Updater|Ready|0|0|{}",
            MISSING_EXE
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock));

    let issues = module.scan(None).await.unwrap();
    let err = module.fix(&issues[0].id, None).await.unwrap_err();

    assert!(err.contains("still reports state 'Ready'"));
    assert!(err.contains("Ghost Updater"));
}

#[tokio::test]
async fn a_disable_the_service_confirms_succeeds() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor\|Ghost Updater|Ready|0|0|{}",
            MISSING_EXE
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock));

    let issues = module.scan(None).await.unwrap();
    assert!(
        module
            .fix(&issues[0].id, None)
            .await
            .unwrap()
            .contains("disabled")
    );
}

#[test]
fn a_state_the_service_would_not_report_is_not_read_as_a_failure() {
    // `$state` on a task that vanished renders as the empty string.
    assert_eq!(
        ScheduledTasksModule::parse_reported_state("WINMEDIC_TASK_STATE="),
        None
    );
    assert_eq!(ScheduledTasksModule::parse_reported_state(""), None);
    assert_eq!(
        ScheduledTasksModule::parse_reported_state("noise\r\nWINMEDIC_TASK_STATE=Disabled\r\n"),
        Some("Disabled".to_string())
    );
}

#[tokio::test]
async fn a_fix_without_a_preceding_scan_refuses_instead_of_guessing() {
    let module = module_with(Vec::new());

    let err = module
        .fix("sched_orphaned_vendor_ghost_deadbeef", None)
        .await
        .unwrap_err();
    assert!(err.contains("Run the scan again"));

    let err = module.fix("something_else", None).await.unwrap_err();
    assert!(err.contains("Unknown issue id"));
}

#[tokio::test]
async fn an_inventory_that_cannot_be_read_fails_the_module() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Schedule.Service",
        CmdOutput::failed(1, "Access to the task scheduler service was denied."),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock));

    let err = module.scan(None).await.unwrap_err();
    assert!(err.contains("Access to the task scheduler service was denied."));
}

#[tokio::test]
async fn partial_inventory_with_nonzero_exit_records_not_checked() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "Schedule.Service",
        CmdOutput::with_output(
            1,
            format!(r"\Vendor\|Ghost Updater|Ready|0|0|{}", MISSING_EXE),
            "Access denied on one folder",
        ),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock));

    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(module.not_checked(), [PARTIAL_INVENTORY_NOT_CHECKED]);
}

/// The scan may be days old. A program that came back since keeps its
/// task, a task already disabled or gone is left alone.
#[tokio::test]
async fn an_orphaned_task_is_looked_at_again_before_it_is_switched_off() {
    let dir = TempDir::new("task_program_back");
    let program = dir.join("tool.exe");
    let line = |state: &str, program: &std::path::Path| {
        CmdOutput::ok(format!(
            "\\Vendor\\|Updater|{state}|0|0|{}",
            program.display()
        ))
    };
    let issue_id = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Updater");
    let module = |mock: &MockCommandRunner| {
        ScheduledTasksModule::with_runner(Arc::new(mock.clone()))
            .with_drive_type(Arc::new(|_| DRIVE_FIXED))
    };
    let disabled = |mock: &MockCommandRunner| {
        mock.executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $false"))
    };

    // Still missing: switched off, as before.
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    mock.add_response("Schedule.Service", line("Ready", &program));
    let task_module = module(&mock);
    let found = task_module.scan(None).await.unwrap();
    assert!(found.iter().any(|i| i.id == issue_id), "{found:?}");
    task_module.fix(&issue_id, None).await.unwrap();
    assert!(disabled(&mock));

    // Reinstalled between the scan and the repair: left on.
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    mock.add_response("Schedule.Service", line("Ready", &program));
    let task_module = module(&mock);
    task_module.scan(None).await.unwrap();
    std::fs::write(&program, b"back").unwrap();
    let said = task_module.fix(&issue_id, None).await.unwrap();
    assert!(said.contains("is there again"), "{said}");
    assert!(!disabled(&mock));
    std::fs::remove_file(&program).unwrap();

    // Disabled between scan and repair: left alone.
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    mock.add_response("GetTask('Updater')", line("Disabled", &program));
    mock.add_response("Schedule.Service", line("Ready", &program));
    let task_module = module(&mock);
    task_module.scan(None).await.unwrap();
    let said = task_module.fix(&issue_id, None).await.unwrap();
    assert!(said.contains("disabled already"), "{said}");
    assert!(!disabled(&mock));

    // Unregistered since: nothing to switch off.
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    mock.add_response("GetTask('Updater')", CmdOutput::ok(""));
    mock.add_response("Schedule.Service", line("Ready", &program));
    let task_module = module(&mock);
    task_module.scan(None).await.unwrap();
    let said = task_module.fix(&issue_id, None).await.unwrap();
    assert!(said.contains("no longer registered"), "{said}");
    assert!(!disabled(&mock));
}

#[tokio::test]
async fn a_failing_task_is_reverified_before_disabling() {
    let mock = MockCommandRunner::new();
    mock.add_response("$task.Enabled = $false", CmdOutput::ok(""));
    // On re-check via single-task COM query, the task now succeeded (0).
    mock.add_response(
        "GetTask('Flaky Sync')",
        CmdOutput::ok(format!(r"\Vendor\|Flaky Sync|Ready|0|0|{}", live_exe())),
    );
    mock.add_response(
        "Schedule.Service",
        inventory(vec![format!(
            r"\Vendor\|Flaky Sync|Ready|2147942402|3|{}",
            live_exe()
        )]),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
    let issues = module.scan(None).await.unwrap();
    let msg = module.fix(&issues[0].id, None).await.unwrap();
    assert!(msg.contains("no longer reports a failed last run"), "{msg}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $false"))
    );
}

#[tokio::test]
async fn fix_without_prior_scan_resolves_task_from_system() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
    );
    mock.add_response(
        "Schedule.Service",
        CmdOutput::ok(r"\Vendor\|Orphaned Task|Ready|0|0|C:\Gone\ghost.exe"),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));

    let issue_id = ScheduledTasksModule::issue_id("sched_orphaned", r"\Vendor\Orphaned Task");
    // No scan() is called here; fix() must dynamically query the system.
    let result = module.fix(&issue_id, None).await.unwrap();

    assert!(result.contains("Orphaned Task"));
    let disable = mock
        .executed()
        .into_iter()
        .find(|c| c.contains("$task.Enabled = $false"))
        .expect("the fix must issue the COM disable script");
    assert!(disable.contains(r"GetFolder('\Vendor')"));
    assert!(disable.contains("GetTask('Orphaned Task')"));
}

/// A protected task stays protected: no `takeown`, no `icacls`.
#[tokio::test]
async fn a_refused_disable_takes_nothing_over() {
    let mock = MockCommandRunner::new();
    mock.add_response(
        "$task.Enabled = $false",
        CmdOutput::with_output(1, "", "Zugriff verweigert"),
    );
    let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
    let task = TaskRef {
        path: r"\Microsoft\Windows\UpdateOrchestrator\".to_string(),
        name: "USO_UxBroker".to_string(),
    };
    let err = module.disable_task(&task).await.unwrap_err();
    assert!(err.contains("Zugriff verweigert"), "{err}");
    let script = mock.executed().remove(0);
    assert!(!script.contains("takeown") && !script.contains("icacls"));
    assert_eq!(crate::utils::cmd::powershell_parse_errors(&script).await, 0);
}

/// Every repair of this module in the development PC's `history.jsonl`:
/// 24 tasks switched off between 2026-08-22 and 2026-10-09, 19 different
/// ones, 14 of them Windows' own.
const SWITCHED_OFF_HISTORY: &[u8] =
    include_bytes!("../../tests/fixtures/files/history_scheduled_tasks_switched_off.bin");

const SECURE_BOOT_UPDATE: &str = r"\Microsoft\Windows\PI\Secure-Boot-Update";

/// The development PC's inventory lines of 2026-11-13, elevated. Secure-
/// Boot-Update has no program: its action is a COM handler.
fn secure_boot_update(state: &str) -> String {
    format!(r"\Microsoft\Windows\PI\|Secure-Boot-Update|{state}|2147944153|0|")
}

/// A log folder of its own, with `history` as the active file.
fn log_dir(name: &str, history: &[u8]) -> TempDir {
    let dir = TempDir::new(&format!("tasks_{name}"));
    dir.write_file("history.jsonl", history);
    dir
}

fn logger(dir: &std::path::Path) -> AuditLogger {
    AuditLogger::with_dir_and_size(dir.to_path_buf(), crate::safety::audit::MAX_LOG_FILE_BYTES)
}

/// A module over `lines` that reads the development PC's history.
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

#[test]
fn the_real_history_names_every_task_winmedic_switched_off() {
    let dir = log_dir("history_real", SWITCHED_OFF_HISTORY);
    let entries = logger(dir.path()).history_mentioning(TASK_MESSAGE_START);
    assert_eq!(entries.len(), 24);
    let off = switched_off_by_winmedic(&entries);
    assert_eq!(off.len(), 19, "{off:?}");
    let day = |task: &str| off.get(&task.to_lowercase()).map(String::as_str);
    assert_eq!(day(SECURE_BOOT_UPDATE), Some("2026-08-22"));
    assert_eq!(
        day(r"\Microsoft\Windows\Time Synchronization\SynchronizeTime"),
        Some("2026-08-22")
    );
    assert_eq!(
        day(r"\CreateExplorerShellUnelevatedTask"),
        Some("2026-08-22")
    );
    assert_eq!(
        day(r"\Microsoft\Windows\WDI\ResolutionHost"),
        Some("2026-09-06")
    );
    // Switched off four times: the last time counts.
    assert_eq!(
        day(r"\Microsoft\Office\Office Startup Maintenance"),
        Some("2026-10-09")
    );
    assert_eq!(day(r"\Microsoft\Windows\Defrag\ScheduledDefrag"), None);
}

#[test]
fn only_a_repair_that_succeeded_and_was_not_taken_back_counts() {
    let off = format!("{TASK_MESSAGE_START}\\A\\Task{SWITCHED_OFF_MESSAGE_END}");
    let on = format!("{TASK_MESSAGE_START}\\A\\Task{SWITCHED_ON_MESSAGE_END}");
    let is_off =
        |entries: &[AuditEntry]| switched_off_by_winmedic(entries).contains_key(r"\a\task");

    assert!(is_off(&[entry("FIX", "scheduled_tasks", "SUCCESS", &off)]));
    // A simulation, a repair that failed, another module's entry.
    assert!(!is_off(&[entry(
        "DRYRUN",
        "scheduled_tasks",
        "SUCCESS",
        &off
    )]));
    assert!(!is_off(&[entry("FIX", "scheduled_tasks", "FAILED", &off)]));
    assert!(!is_off(&[entry(
        "FIX",
        "registry_startup",
        "SUCCESS",
        &off
    )]));
    // Switched back on since, and switched off once more after that.
    let fix = |details: &str| entry("FIX", "scheduled_tasks", "SUCCESS", details);
    assert!(!is_off(&[fix(&off), fix(&on)]));
    assert!(is_off(&[fix(&off), fix(&on), fix(&off)]));
    // A name with a quote in it is read whole.
    let quoted = format!("{TASK_MESSAGE_START}\\A\\It's{SWITCHED_OFF_MESSAGE_END}");
    assert!(switched_off_by_winmedic(&[fix(&quoted)]).contains_key(r"\a\it's"));
}

/// Secure-Boot-Update as it was on the development PC until someone
/// switched it back on by hand: off since WinMedic's repair of
/// 2026-08-22.
#[tokio::test]
async fn a_windows_task_winmedic_switched_off_is_offered_to_switch_back_on() {
    let (module, _mock, _dir) =
        module_with_history("reenable_scan", vec![secure_boot_update("Disabled")]);
    let issues = module.scan(None).await.unwrap();
    assert_eq!(issues.len(), 1, "{issues:?}");
    let issue = &issues[0];
    assert!(issue.id.starts_with("sched_reenable_"), "{}", issue.id);
    assert_eq!(
        issue.title,
        "WinMedic switched off Windows' own task 'Secure-Boot-Update'"
    );
    assert_eq!(
        issue.description,
        r"WinMedic switched off '\Microsoft\Windows\PI\Secure-Boot-Update' on 2026-08-22. Versions up to 0.9.0 did that to Windows' own tasks too. While it is off, the upkeep it does stops."
    );
    assert_eq!(issue.severity, Severity::Warning);
    assert_eq!(issue.risk_score, RiskScore::Low);
    assert_eq!(issue.benefit, Some(RepairBenefit::WindowsParts));
    assert_eq!(issue.pace, Some(RepairPace::Quick));
    assert!(issue.is_selected && !issue.advice_only);
    assert!(issue.fix_steps[0].contains("Secure-Boot-Update"));
    assert!(
        issue
            .technical_details
            .contains("Switched off by WinMedic: 2026-08-22 (audit log)"),
        "{}",
        issue.technical_details
    );
}

/// What the log does not make WinMedic's doing stays as it is: a task of
/// Windows that someone else switched off, one that is on again, and a
/// task that is not Windows' own, which WinMedic was right to switch off.
#[tokio::test]
async fn tasks_winmedic_did_not_switch_off_or_that_are_not_windows_own_are_left_alone() {
    let (module, _mock, _dir) = module_with_history(
        "reenable_others",
        vec![
            r"\Microsoft\Windows\Defrag\|ScheduledDefrag|Disabled|0|0|".to_string(),
            secure_boot_update("Ready"),
            format!(
                r"\GoogleUserPEH\|RunPlatformExperienceHelper_Daily|Disabled|2147942402|84|{MISSING_EXE}"
            ),
        ],
    );
    let issues = module.scan(None).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
}

/// The three still off on the development PC, such as Location's
/// Notifications: Windows registers them for a program it does not ship.
/// Switched back on, the task would fail at every trigger and become the
/// advice about a deleted program, for good.
#[tokio::test]
async fn a_task_whose_program_does_not_exist_is_named_in_the_log_and_is_no_finding() {
    let (module, _mock, _dir) = module_with_history(
        "reenable_missing",
        vec![format!(
            r"\Microsoft\Windows\Location\|Notifications|Disabled|2147942402|0|{MISSING_EXE}"
        )],
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let issues = module.scan(Some(tx)).await.unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    let mut log = Vec::new();
    while let Ok(progress) = rx.try_recv() {
        log.extend(progress.log_message);
    }
    assert!(
        log.iter().any(|line| line.starts_with(
            r"Not a finding: WinMedic switched off '\Microsoft\Windows\Location\Notifications' on 2026-08-22, but its program"
        )),
        "{log:?}"
    );
    assert!(
        log.iter().any(|line| line.ends_with(
            "1 already disabled (skipped), 0 of them Windows' own that WinMedic switched off."
        )),
        "{log:?}"
    );
}

/// A module that is given no log, as every one built in a test or around
/// another runner, reports nothing and reads nothing.
#[tokio::test]
async fn without_a_log_nothing_is_offered() {
    let module = module_with(vec![secure_boot_update("Disabled")]);
    assert!(module.scan(None).await.unwrap().is_empty());
    assert!(module.switched_off().await.is_empty());
}

#[tokio::test]
async fn the_repair_enables_the_task_reads_it_back_and_the_log_then_clears_it() {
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
        r"Scheduled task '\Microsoft\Windows\PI\Secure-Boot-Update' switched back on."
    );
    let executed = mock.executed();
    let enable: Vec<&String> = executed
        .iter()
        .filter(|c| c.contains("$task.Enabled = $true"))
        .collect();
    assert_eq!(enable.len(), 1, "{executed:?}");
    assert!(
        enable[0].contains(r"GetFolder('\Microsoft\Windows\PI')")
            && enable[0].contains("GetTask('Secure-Boot-Update')"),
        "{}",
        enable[0]
    );

    // The engine records the repair with that message. From then on the
    // task is not WinMedic's doing any more: switched off again by the
    // user, it is left alone.
    logger(dir.path()).log(
        "FIX",
        "scheduled_tasks",
        &issues[0].title,
        "SUCCESS",
        &message,
    );
    assert!(module.scan(None).await.unwrap().is_empty());
    let err = module.fix(&issues[0].id, None).await.unwrap_err();
    assert!(err.contains("does not say that it switched off"), "{err}");
    assert_eq!(
        mock.executed()
            .iter()
            .filter(|c| c.contains("$task.Enabled = $true"))
            .count(),
        1
    );
}

/// After a restart of the app every task has an id of this kind. Only
/// the log decides, so a task of Windows that the user switched off is
/// not switched on, and neither is one that is not Windows' own.
#[tokio::test]
async fn the_repair_switches_on_nothing_the_log_does_not_name() {
    let defrag = r"\Microsoft\Windows\Defrag\ScheduledDefrag";
    let google = r"\GoogleUserPEH\RunPlatformExperienceHelper_Daily";
    let (module, mock, _dir) = module_with_history(
        "reenable_guard",
        vec![
            r"\Microsoft\Windows\Defrag\|ScheduledDefrag|Disabled|0|0|".to_string(),
            format!(
                r"\GoogleUserPEH\|RunPlatformExperienceHelper_Daily|Disabled|2147942402|84|{MISSING_EXE}"
            ),
        ],
    );
    mock.add_response(
        "$task.Enabled = $true",
        CmdOutput::ok("WINMEDIC_TASK_STATE=Ready"),
    );
    for task in [defrag, google] {
        let id = ScheduledTasksModule::issue_id("sched_reenable", task);
        let err = module.fix(&id, None).await.unwrap_err();
        assert_eq!(
            err,
            format!(
                "WinMedic's log does not say that it switched off '{task}'. The task was left off."
            )
        );
    }
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $true")),
        "{:?}",
        mock.executed()
    );
}

#[tokio::test]
async fn a_task_that_is_on_again_or_gone_since_the_scan_is_left_alone() {
    let (module, mock, _dir) =
        module_with_history("reenable_settled", vec![secure_boot_update("Disabled")]);
    let issues = module.scan(None).await.unwrap();
    let id = issues[0].id.clone();

    mock.add_response_after(
        "$folders.Enqueue",
        "$t = $service.GetFolder",
        inventory(vec![secure_boot_update("Ready")]),
    );
    let message = module.fix(&id, None).await.unwrap();
    assert_eq!(
        message,
        format!("'{SECURE_BOOT_UPDATE}' is on already. Nothing was changed.")
    );
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $true"))
    );

    let (module, mock, _dir) = module_with_history("reenable_gone", Vec::new());
    let message = module.fix(&id, None).await.unwrap_err();
    assert!(message.contains("Run the scan again"), "{message}");
    assert!(
        !mock
            .executed()
            .iter()
            .any(|c| c.contains("$task.Enabled = $true"))
    );
}

/// Windows refusing, or accepting the command without applying it, as it
/// does for the tasks it protects: the finding stays open.
#[tokio::test]
async fn an_enable_windows_refuses_or_swallows_is_a_failure() {
    for (answer, expected) in [
        (
            CmdOutput::ok("WINMEDIC_TASK_STATE=Disabled"),
            "is still disabled after enabling it",
        ),
        (
            CmdOutput::failed(1, "Access is denied."),
            "Could not switch '\\Microsoft\\Windows\\PI\\Secure-Boot-Update' back on: Access is denied.",
        ),
    ] {
        let (module, mock, _dir) =
            module_with_history("reenable_refused", vec![secure_boot_update("Disabled")]);
        mock.add_response("$task.Enabled = $true", answer);
        let issues = module.scan(None).await.unwrap();
        let err = module.fix(&issues[0].id, None).await.unwrap_err();
        assert!(err.contains(expected), "{err}");
    }
}

#[tokio::test]
async fn the_com_scripts_parse_whatever_the_task_is_called() {
    let task = TaskRef {
        path: r"\Microsoft\Windows\It's [here]\".to_string(),
        name: "Task [1] (1) $x; `n".to_string(),
    };
    for script in [
        TASK_INVENTORY_SCRIPT.to_string(),
        ScheduledTasksModule::single_task_script(&task),
        ScheduledTasksModule::disable_script(&task),
        ScheduledTasksModule::enable_script(&task),
    ] {
        assert_eq!(
            crate::utils::cmd::powershell_parse_errors(&script).await,
            0,
            "{script}"
        );
    }
}

#[test]
fn single_task_script_only_treats_not_found_as_missing_and_fails_on_other_com_errors() {
    let task = TaskRef {
        path: r"\Vendor\".to_string(),
        name: "ProtectedTask".to_string(),
    };
    let script = ScheduledTasksModule::single_task_script(&task);
    assert!(
        !script.contains("catch { exit 0 }"),
        "blanket catch {{ exit 0 }} swallows E_ACCESSDENIED and COM/RPC errors: {script}"
    );
    assert!(
        script.contains("$ErrorActionPreference = 'Stop'"),
        "{script}"
    );
    assert!(
        script.contains("[System.IO.FileNotFoundException]")
            && script.contains("[System.IO.DirectoryNotFoundException]")
            && script.contains("-2147024894")
            && script.contains("-2147024893"),
        "{script}"
    );
    assert!(
        script.contains("[Console]::Error.WriteLine($e.Message); exit 1"),
        "{script}"
    );
}

#[tokio::test]
async fn com_access_or_rpc_errors_during_recheck_return_err_across_all_repair_paths() {
    let failures = [
        (
            CmdOutput::failed(1, "Access is denied. (0x80070005)"),
            "Access is denied. (0x80070005)",
        ),
        (
            CmdOutput::with_output(
                1,
                "WARNING: stray stdout",
                "The RPC server is unavailable. (0x800706BA)",
            ),
            "The RPC server is unavailable. (0x800706BA)",
        ),
    ];

    for (failure, expected_detail) in failures {
        // 1. Orphaned task path (`settled_since_the_scan`)
        let mock = MockCommandRunner::new();
        mock.add_response(
            "$folders.Enqueue",
            inventory(vec![format!(r"\Vendor\|Orphan|Ready|0|0|{MISSING_EXE}")]),
        );
        mock.add_response("$t = $service.GetFolder", failure.clone());
        let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
        let issues = module.scan(None).await.unwrap();
        let err = module.fix(&issues[0].id, None).await.unwrap_err();
        assert!(
            err.contains("The task could not be read again") && err.contains(expected_detail),
            "{err}"
        );
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("$task.Enabled ="))
        );

        // 2. Failing task path (`failing_settled_since_the_scan`)
        let mock = MockCommandRunner::new();
        mock.add_response(
            "$folders.Enqueue",
            inventory(vec![format!(
                r"\Vendor\|Flaky|Ready|2147942402|2|{}",
                live_exe()
            )]),
        );
        mock.add_response("$t = $service.GetFolder", failure.clone());
        let module = ScheduledTasksModule::with_runner(Arc::new(mock.clone()));
        let issues = module.scan(None).await.unwrap();
        let err = module.fix(&issues[0].id, None).await.unwrap_err();
        assert!(
            err.contains("The task could not be read again") && err.contains(expected_detail),
            "{err}"
        );
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("$task.Enabled ="))
        );

        // 3. Re-enable path (`switch_back_on`)
        let (module, mock, _dir) =
            module_with_history("reenable_com_err", vec![secure_boot_update("Disabled")]);
        mock.add_response_after(
            "$folders.Enqueue",
            "$t = $service.GetFolder",
            failure.clone(),
        );
        let issues = module.scan(None).await.unwrap();
        let err = module.fix(&issues[0].id, None).await.unwrap_err();
        assert!(
            err.contains("The task could not be read again") && err.contains(expected_detail),
            "{err}"
        );
        assert!(
            !mock
                .executed()
                .iter()
                .any(|c| c.contains("$task.Enabled ="))
        );
    }
}
