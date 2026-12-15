//! Scheduled task diagnostics.
//!
//! Structurally the sibling of [`crate::modules::registry_startup`]: both look
//! for launch points that survived the software they were installed for. The
//! difference is what a repair may do. An orphaned `Run` value is a registry
//! value that can be exported and put back verbatim, so that module deletes it.
//! A scheduled task carries triggers, principals and settings that no `.reg`
//! snapshot covers, so nothing here deletes anything — the fix disables the
//! task, which Task Scheduler reverses with a single `Enable-ScheduledTask`.

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::safety::audit::{AuditEntry, AuditLogger};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted};
use crate::utils::system_info::{DriveTypeSource, is_gone, on_fixed_drive, real_drive_type};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// One line per registered task: path, name, state, last result, missed runs,
/// and the executable of the first action that has one.
///
/// Read through the Task Scheduler's own COM API rather than
/// `Get-ScheduledTask | Get-ScheduledTaskInfo`, which is WMI and asks it once
/// more per task: on a busy CI runner that took longer than twice 45 seconds.
/// Both print the same lines (compared for all 203 tasks of a Windows 11 PC):
/// hidden tasks included, the state as the name `Get-ScheduledTask` prints,
/// the result as the unsigned number `Get-ScheduledTaskInfo` prints. A folder
/// or task this account cannot read is skipped or left with empty fields
/// rather than aborting the inventory, which is why every numeric field is
/// parsed as optional below.
const TASK_INVENTORY_SCRIPT: &str = concat!(
    "$states = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }; ",
    "$service = New-Object -ComObject Schedule.Service; $service.Connect(); ",
    "$folders = [System.Collections.Generic.Queue[object]]::new(); $folders.Enqueue($service.GetFolder('\\')); ",
    "while ($folders.Count) { $folder = $folders.Dequeue(); ",
    "try { foreach ($sub in $folder.GetFolders(0)) { $folders.Enqueue($sub) } } catch { } ",
    "$path = if ($folder.Path -eq '\\') { '\\' } else { $folder.Path + '\\' }; ",
    "try { $tasks = $folder.GetTasks(1) } catch { continue }; ",
    "foreach ($t in $tasks) { $exec = $null; $state = ''; $result = ''; $missed = ''; ",
    "try { foreach ($a in $t.Definition.Actions) { if ($a.Type -eq 0 -and $a.Path) { $exec = $a.Path; break } } } catch { } ",
    "try { $s = $t.State; if ($null -ne $s) { $state = $states[[int]$s] } } catch { } ",
    "try { $r = $t.LastTaskResult; if ($null -ne $r) { $result = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$r), 0) } } catch { } ",
    "try { $m = $t.NumberOfMissedRuns; if ($null -ne $m) { $missed = $m } } catch { } ",
    r#""$path|$($t.Name)|$state|$result|$missed|$exec" } }"#,
);

const PARTIAL_INVENTORY_NOT_CHECKED: &str =
    "Some scheduled tasks could not be read: Task Scheduler reported an error while listing them.";

/// Extensions Windows resolves when a task's executable path omits its extension.
const IMPLICIT_EXECUTABLE_EXTENSIONS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];

/// Normalize a task folder path for `Schedule.Service`'s `GetFolder(...)`,
/// which expects `\` for the root and no trailing backslash on subfolders.
fn com_folder_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('\\');
    if trimmed.is_empty() { r"\" } else { trimmed }
}

/// Task Scheduler result codes that report a *state*, not a failed run.
///
/// `LastTaskResult` is overloaded: it holds either the exit code of the last
/// run or one of the `SCHED_S_*` status values. Treating the latter as failures
/// would flag every task that has simply never run yet — on a fresh install
/// that is most of them.
const BENIGN_TASK_RESULTS: &[i64] = &[
    0,      // the last run succeeded
    267008, // 0x41300 SCHED_S_TASK_READY
    267009, // 0x41301 SCHED_S_TASK_RUNNING
    267010, // 0x41302 SCHED_S_TASK_DISABLED
    267011, // 0x41303 SCHED_S_TASK_HAS_NOT_RUN
    267012, // 0x41304 SCHED_S_TASK_NO_MORE_RUNS
    267014, // 0x41306 SCHED_S_TASK_TERMINATED (stopped by the user)
    267045, // 0x41325 SCHED_S_TASK_QUEUED
];

/// `ERROR_SERVICE_ALREADY_RUNNING` (1056, 0x420) as the exit code of `sc.exe`.
///
/// Windows' own `Time Synchronization\SynchronizeTime` runs
/// `%windir%\system32\sc.exe start w32time task_started`, and `sc` ends with
/// this code whenever the time service already runs: the task did what it is
/// there for. Only starting a service returns it, so the program alone tells
/// it apart; the inventory does not read the arguments.
const SERVICE_ALREADY_RUNNING: i64 = 1056;

/// The environment variables that name the same folder whichever account
/// asks.
const MACHINE_WIDE_VARIABLES: &[&str] = &[
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
    "PUBLIC",
];

/// Folder of the tasks Windows registers for its own upkeep.
const WINDOWS_TASK_FOLDER: &str = r"\Microsoft\Windows\";

/// Update Orchestrator task folder under [`WINDOWS_TASK_FOLDER`].
const UPDATE_ORCHESTRATOR_FOLDER: &str = r"\Microsoft\Windows\UpdateOrchestrator\";

/// Folder of the tasks Office Click-to-Run registers.
const OFFICE_TASK_FOLDER: &str = r"\Microsoft\Office\";

/// Explorer registers this one in the root folder, not under
/// [`WINDOWS_TASK_FOLDER`], to start itself again without elevation.
const EXPLORER_UNELEVATED_TASK: &str = "CreateExplorerShellUnelevatedTask";

/// Who registered a task, which decides whether switching it off is a repair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskOwner {
    /// Windows' own upkeep: the clock, Secure Boot updates, disk cleanup.
    /// Switched off, that upkeep stops and nothing says so; the repair did
    /// that to ten of them on one PC (#172).
    Windows,
    /// Office Click-to-Run registers every task in its folder again with
    /// each update, which switches a disabled one back on: a failing one was
    /// "repaired" again after every update (#171).
    Office,
    /// Anything else, as far as the folder tells.
    Other,
}

impl TaskOwner {
    fn of(path: &str, name: &str) -> Self {
        let in_folder = |folder: &str| {
            path.get(..folder.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(folder))
        };
        if in_folder(WINDOWS_TASK_FOLDER)
            || (path == r"\" && name.eq_ignore_ascii_case(EXPLORER_UNELEVATED_TASK))
        {
            TaskOwner::Windows
        } else if in_folder(OFFICE_TASK_FOLDER) {
            TaskOwner::Office
        } else {
            TaskOwner::Other
        }
    }
}

/// Stands in for a PowerShell failure that carried no stderr of its own.
const NO_DETAIL: &str = "PowerShell reported no detail";

/// Prefix the disable script uses to report the task's state back to WinMedic.
///
/// `Disable-ScheduledTask` succeeding is not the same as the task being off.
/// A task the machine protects can swallow the change and still exit zero, and
/// reporting that as a repaired issue is what left the user fixing the same
/// finding over and over. Reading the state back turns that into an honest
/// failure the user can act on.
const STATE_MARKER: &str = "WINMEDIC_TASK_STATE=";

/// How a repair here reports the task it switched off or back on: the
/// details of its `FIX` entry in the audit log, the same in every language.
/// The scan reads them back to learn what WinMedic itself switched off.
const TASK_MESSAGE_START: &str = "Scheduled task '";
const SWITCHED_OFF_MESSAGE_END: &str =
    "' disabled. Re-enable it at any time with 'Enable-ScheduledTask'.";
const SWITCHED_ON_MESSAGE_END: &str = "' switched back on.";

/// The tasks WinMedic switched off and has not switched back on since, by
/// their full path in lower case, with the day it switched them off.
///
/// `entries` are the audit log's, oldest first. Only a repair of this module
/// that succeeded counts, so a simulation, a refused repair and a task the
/// user or another tool switched off are not in here.
fn switched_off_by_winmedic(entries: &[AuditEntry]) -> HashMap<String, String> {
    let mut off = HashMap::new();
    for entry in entries {
        if entry.action_type != "FIX"
            || entry.module_id != "scheduled_tasks"
            || entry.status != "SUCCESS"
        {
            continue;
        }
        let Some(rest) = entry.details.strip_prefix(TASK_MESSAGE_START) else {
            continue;
        };
        if let Some(task) = rest.strip_suffix(SWITCHED_OFF_MESSAGE_END) {
            let day = entry.timestamp.get(..10).unwrap_or(&entry.timestamp);
            off.insert(task.to_lowercase(), day.to_string());
        } else if let Some(task) = rest.strip_suffix(SWITCHED_ON_MESSAGE_END) {
            off.remove(&task.to_lowercase());
        }
    }
    off
}

/// A task as the inventory script reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScheduledTask {
    /// Folder, always with a leading and trailing backslash, e.g. `\Microsoft\`.
    path: String,
    name: String,
    state: String,
    last_result: Option<i64>,
    missed_runs: u32,
    /// The action's program, exactly as registered — unexpanded and unquoted.
    execute: String,
}

impl ScheduledTask {
    /// Fully qualified task identifier, the form Task Scheduler itself prints.
    fn full_path(&self) -> String {
        format!("{}{}", self.path, self.name)
    }

    /// Whether the last run reported a real failure rather than a status code.
    ///
    /// Not every other number is one. A value whose two top bits are 01 is
    /// informational, as an NTSTATUS and as an HRESULT:
    /// `CreateExplorerShellUnelevatedTask` ends with 0x40010004
    /// (`DBG_TERMINATE_PROCESS`) whenever Explorer is closed. And a task
    /// without a program runs a COM handler, whose result is an HRESULT:
    /// without the failure bit (0x80000000) it reports no failure, such as
    /// the 0x10000000 of `BgTaskRegistrationMaintenanceTask`. Both were
    /// "last run failed" on every PC.
    fn last_run_failed(&self) -> bool {
        let Some(result) = self.last_result else {
            return false;
        };
        if BENIGN_TASK_RESULTS.contains(&result)
            || (result == SERVICE_ALREADY_RUNNING && self.runs_sc())
        {
            return false;
        }
        // Task Scheduler stores 32 bits; the inventory prints them unsigned.
        let code = result as u32;
        if code >> 30 == 0b01 {
            return false;
        }
        if self.execute.trim().is_empty() {
            return code & 0x8000_0000 != 0;
        }
        true
    }

    /// Whether the action's program is `sc.exe`, with or without a folder.
    fn runs_sc(&self) -> bool {
        let program = self.execute.trim().trim_matches('"');
        let file = program.rsplit(['\\', '/']).next().unwrap_or(program);
        file.eq_ignore_ascii_case("sc.exe") || file.eq_ignore_ascii_case("sc")
    }

    fn owner(&self) -> TaskOwner {
        TaskOwner::of(&self.path, &self.name)
    }

    /// Whether Task Scheduler currently refuses to run this task at all.
    ///
    /// This is exactly the state [`ScheduledTasksModule::fix`] leaves a task
    /// in, and it is what makes a repair stick: a disabled task fires on no
    /// trigger, so neither a deleted target nor a stale `LastTaskResult` can
    /// cause anything further. Without this check the scan re-raised every
    /// task it had just switched off — Windows never resets `LastTaskResult`,
    /// and disabling a task obviously does not restore its missing program —
    /// so the same findings came back on every run, repair after repair.
    fn is_disabled(&self) -> bool {
        self.state.trim().eq_ignore_ascii_case("Disabled")
    }

    /// Whether this is a known Windows inbox task whose target binary Microsoft
    /// removed in Windows 11 while leaving the task registered.
    ///
    /// On healthy Windows 11 (24H2/25H2/26H2) installations and after in-place
    /// repairs, Windows itself registers tasks under
    /// `\Microsoft\Windows\UpdateOrchestrator\` (such as `USO_UxBroker`,
    /// `MusUx_LogonUpdateResults`, `Reboot_AC`, `Reboot_Battery`) pointing at
    /// `%systemroot%\system32\MusNotification.exe`, even though Microsoft
    /// retired `MusNotification.exe` in favour of modern update notifications
    /// (`MusUpdateHandlers*.dll`). Neither DISM nor SFC will ever restore it,
    /// so reporting it as a Warning with advice to run DISM/SFC is a false
    /// positive that drags down the health score.
    fn is_known_retired_windows_task(&self, missing: &std::path::Path) -> bool {
        if self.owner() != TaskOwner::Windows {
            return false;
        }
        let in_update_orchestrator = self
            .path
            .get(..UPDATE_ORCHESTRATOR_FOLDER.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(UPDATE_ORCHESTRATOR_FOLDER));
        let targets_mus_notification = missing
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("MusNotification.exe"));
        in_update_orchestrator && targets_mus_notification
    }
}

/// What [`ScheduledTasksModule::fix`] needs to address a finding, kept from the
/// scan that raised it.
///
/// The issue id cannot carry the task path losslessly — task names contain
/// spaces, braces and non-ASCII characters that would have to survive a round
/// trip through an identifier that is also shown in the UI and written to the
/// audit log. Remembering the pair is exact where re-deriving it is guesswork.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskRef {
    path: String,
    name: String,
}

pub struct ScheduledTasksModule {
    runner: Arc<dyn CommandRunner>,
    /// Issue id -> the task that issue was raised for, filled in by `scan`.
    known_tasks: Arc<Mutex<HashMap<String, TaskRef>>>,
    /// Which drive letters are fixed disks of this PC; see
    /// [`Self::missing_target`].
    drive_type: DriveTypeSource,
    /// The audit log that says which tasks WinMedic itself switched off.
    /// Inert unless [`Self::reading_history`] names one, so a module built
    /// in a test never reads the log of the PC it runs on.
    history: AuditLogger,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

impl Default for ScheduledTasksModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ScheduledTasksModule {
    pub fn new() -> Self {
        Self::with_runner(Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            runner,
            known_tasks: Arc::new(Mutex::new(HashMap::new())),
            drive_type: real_drive_type(),
            history: AuditLogger::inert(),
            not_checked: Default::default(),
        }
    }

    /// Read what WinMedic switched off from `history`, to offer switching
    /// Windows' own tasks back on.
    pub fn reading_history(mut self, history: AuditLogger) -> Self {
        self.history = history;
        self
    }

    /// For tests: drives other than the machine's own.
    pub fn with_drive_type(mut self, drive_type: DriveTypeSource) -> Self {
        self.drive_type = drive_type;
        self
    }

    /// Parse one `path|name|state|result|missed|execute` line.
    ///
    /// Split into exactly six fields from the left, so a `|` inside the program
    /// path stays part of the program path instead of shifting every later
    /// field by one. A line without all six separators is skipped rather than
    /// guessed at.
    fn parse_task_line(line: &str) -> Option<ScheduledTask> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }

        let mut fields = line.splitn(6, '|');
        let path = fields.next()?.trim().to_string();
        let name = fields.next()?.trim().to_string();
        let state = fields.next()?.trim().to_string();
        let last_result_raw = fields.next()?.trim();
        let missed_raw = fields.next()?.trim();
        let execute = fields.next()?.trim().to_string();

        if name.is_empty() {
            return None;
        }

        Some(ScheduledTask {
            path,
            name,
            state,
            last_result: last_result_raw.parse::<i64>().ok(),
            missed_runs: missed_raw.parse::<u32>().unwrap_or(0),
            execute,
        })
    }

    /// Expand the `%NAME%` references that mean the same for every account,
    /// [`MACHINE_WIDE_VARIABLES`], against this process's environment.
    ///
    /// Any other variable is left standing, as is an unset one, rather than
    /// replaced: `%AppDir%\tool.exe` collapsing to `\tool.exe` would look
    /// like a real absolute path to a file that does not exist, which is
    /// exactly the false positive this module must not produce.
    ///
    /// `%LOCALAPPDATA%`, `%APPDATA%`, `%USERPROFILE%` and `%TEMP%` belong to
    /// the account a task runs as. WinMedic sees every account's tasks and
    /// would expand them with the environment of the account it was elevated
    /// with: the per-user OneDrive updater of another account was looked for
    /// in the wrong profile and reported as pointing at a deleted program
    /// (#268).
    fn expand_env_vars(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;

        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];

            match after.find('%') {
                Some(end) => {
                    let var_name = &after[..end];
                    let machine_wide = MACHINE_WIDE_VARIABLES
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(var_name));
                    match std::env::var(var_name) {
                        Ok(value) if machine_wide => out.push_str(&value),
                        _ => {
                            // Another account's, unset, or an empty `%%`:
                            // keep the text verbatim.
                            out.push('%');
                            out.push_str(var_name);
                            out.push('%');
                        }
                    }
                    rest = &after[end + 1..];
                }
                None => {
                    // A lone `%` with no closing partner ends the expansion.
                    out.push('%');
                    out.push_str(after);
                    return out;
                }
            }
        }

        out.push_str(rest);
        out
    }

    /// The program a task launches, if it can be resolved to an absolute path
    /// that is definitely missing.
    ///
    /// Deliberately conservative — every branch that cannot *prove* the target
    /// is gone returns `None`, because the cost of a false positive here is
    /// telling the user to switch off a task that works:
    ///
    /// - A bare command name (`powershell.exe`, `sc.exe`) is resolved through
    ///   `PATH` by Task Scheduler, which this module does not replicate.
    /// - A path still holding an unexpanded `%VAR%` is not absolute, so it
    ///   never reaches the existence check.
    /// - A relative path is interpreted against the task's working directory,
    ///   which the inventory does not read.
    /// - A path that is not on a fixed drive of this PC: WinMedic runs
    ///   elevated, and the drive letters the user mapped belong to the
    ///   unelevated session, so a program on a mapped drive looks missing, as
    ///   does one on an unplugged USB disk or a share that does not answer.
    ///
    /// The 64-bit builds WinMedic ships see `System32` unredirected, so a task
    /// launching a 64-bit-only system binary is checked against the directory
    /// Task Scheduler itself would use.
    fn missing_target(execute: &str, drive_type: &dyn Fn(char) -> u32) -> Option<PathBuf> {
        let trimmed = execute.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            return None;
        }

        let expanded = Self::expand_env_vars(trimmed);
        // An unexpanded `%VAR%` anywhere in the path (e.g.
        // `C:\Users\%USERNAME%\...`) cannot be judged safely: `%` is legal on
        // NTFS so `try_exists` would return `Ok(false)`.
        if expanded.contains('%') {
            return None;
        }
        let cleaned = expanded.trim().trim_matches('"');
        let path = PathBuf::from(cleaned);
        if !path.is_absolute() || !on_fixed_drive(&path, drive_type) {
            return None;
        }

        let mut candidates = vec![path.clone()];
        if path.extension().is_none() {
            for ext in IMPLICIT_EXECUTABLE_EXTENSIONS {
                candidates.push(PathBuf::from(format!("{cleaned}{ext}")));
            }
        }
        candidates.iter().all(|c| is_gone(c)).then_some(path)
    }

    /// Build a stable, unique and still human-readable issue id for a task.
    ///
    /// The slug is what the user sees in the issue list; the hash suffix is
    /// what keeps two tasks whose names differ only in punctuation — or beyond
    /// the slug's length limit — from colliding into one id.
    fn issue_id(prefix: &str, full_path: &str) -> String {
        let mut slug: String = full_path
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();

        // ASCII by construction, so a byte-index truncation cannot split a char.
        slug.truncate(48);
        let slug = slug.trim_matches('_');

        let digest = Sha256::digest(full_path.as_bytes());
        // Hex by hand: the sha2 0.11 digest output has no LowerHex impl, and four
        // bytes are exactly the eight characters the suffix wants.
        let short_hash: String = digest[..4].iter().map(|b| format!("{:02x}", b)).collect();

        if slug.is_empty() {
            format!("{}_{}", prefix, short_hash)
        } else {
            format!("{}_{}_{}", prefix, slug, short_hash)
        }
    }

    /// Record which task an issue belongs to so `fix` can act on it later.
    fn remember(&self, issue_id: &str, task: &ScheduledTask) {
        if let Ok(mut known) = self.known_tasks.lock() {
            known.insert(
                issue_id.to_string(),
                TaskRef {
                    path: task.path.clone(),
                    name: task.name.clone(),
                },
            );
        }
    }

    /// The state the disable script read back, if it got that far and the
    /// service answered.
    fn parse_reported_state(stdout: &str) -> Option<String> {
        stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix(STATE_MARKER))
            .map(str::trim)
            .filter(|state| !state.is_empty())
            .map(str::to_string)
    }

    fn lookup(&self, issue_id: &str) -> Option<TaskRef> {
        self.known_tasks.lock().ok()?.get(issue_id).cloned()
    }

    /// Query the registered scheduled tasks from the system to populate known tasks
    /// when the module has no cached entries (e.g. after an app restart or engine rebuild).
    async fn refresh_known_tasks(&self) -> Result<(), String> {
        let out = self
            .runner
            .query_powershell(TASK_INVENTORY_SCRIPT, Duration::from_secs(45))
            .await?;

        if !out.success && out.stdout.trim().is_empty() {
            return Err(out.stderr);
        }

        if let Ok(mut known) = self.known_tasks.lock() {
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                // The inventory line starts with the path and the name.
                let mut fields = trimmed.split('|');
                if let (Some(path), Some(name)) = (fields.next(), fields.next()) {
                    let path = path.trim();
                    let name = name.trim();
                    if name.is_empty() {
                        continue;
                    }
                    let full = format!("{}{}", path, name);
                    let task_ref = TaskRef {
                        path: path.to_string(),
                        name: name.to_string(),
                    };
                    for prefix in ["sched_orphaned", "sched_failing", "sched_reenable"] {
                        known.insert(Self::issue_id(prefix, &full), task_ref.clone());
                    }
                }
            }
        }
        Ok(())
    }

    /// Query a single registered task via `Schedule.Service` COM API instead of
    /// dumping all 200+ tasks.
    fn single_task_script(task: &TaskRef) -> String {
        let folder = com_folder_path(&task.path);
        format!(
            concat!(
                "$ErrorActionPreference = 'Stop'; ",
                "$states = @{{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }}; ",
                "$service = New-Object -ComObject Schedule.Service; $service.Connect(); ",
                "try {{ $t = $service.GetFolder({0}).GetTask({1}) }} catch {{ ",
                "$e = $_.Exception; while ($e.InnerException) {{ $e = $e.InnerException }}; ",
                "if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException] ",
                "-or $e.HResult -eq -2147024894 -or $e.HResult -eq -2147024893) {{ exit 0 }}; ",
                "[Console]::Error.WriteLine($e.Message); exit 1 }}; ",
                "$path = {2}; $exec = $null; $state = ''; $result = ''; $missed = ''; ",
                "try {{ foreach ($a in $t.Definition.Actions) {{ if ($a.Type -eq 0 -and $a.Path) {{ $exec = $a.Path; break }} }} }} catch {{ }} ",
                "try {{ $s = $t.State; if ($null -ne $s) {{ $state = $states[[int]$s] }} }} catch {{ }} ",
                "try {{ $r = $t.LastTaskResult; if ($null -ne $r) {{ $result = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$r), 0) }} }} catch {{ }} ",
                "try {{ $m = $t.NumberOfMissedRuns; if ($null -ne $m) {{ $missed = $m }} }} catch {{ }} ",
                r#""$path|$($t.Name)|$state|$result|$missed|$exec""#,
            ),
            ps_single_quoted(folder),
            ps_single_quoted(&task.name),
            ps_single_quoted(&task.path),
        )
    }

    /// `task` as Task Scheduler lists it now; `None` once it is no longer
    /// registered.
    async fn task_now(&self, task: &TaskRef) -> Result<Option<ScheduledTask>, String> {
        let script = Self::single_task_script(task);
        let out = self
            .runner
            .query_powershell(&script, Duration::from_secs(20))
            .await
            .map_err(|e| format!("The task could not be read again ({e}). Nothing was changed."))?;
        if !out.success {
            let detail = out.stderr.trim();
            let detail = if detail.is_empty() { NO_DETAIL } else { detail };
            return Err(format!(
                "The task could not be read again ({detail}). Nothing was changed."
            ));
        }
        Ok(out
            .stdout
            .lines()
            .filter_map(Self::parse_task_line)
            .find(|now| now.path == task.path && now.name == task.name))
    }

    /// What the audit log says WinMedic switched off and has not switched
    /// back on; see [`switched_off_by_winmedic`]. Off the runtime: the log
    /// and its rotated files are up to 30 MB.
    async fn switched_off(&self) -> HashMap<String, String> {
        if !self.history.is_live() {
            return HashMap::new();
        }
        let history = self.history.clone();
        tokio::task::spawn_blocking(move || {
            switched_off_by_winmedic(&history.history_mentioning(TASK_MESSAGE_START))
        })
        .await
        .unwrap_or_default()
    }

    /// What an orphaned task's program looks like now, read again from Task
    /// Scheduler: `Ok(None)` while the task still points at a missing file,
    /// and otherwise why there is nothing to switch off any more.
    ///
    /// The repair acted on the scan's verdict. The window offers the last
    /// scan from disk, hours or days old, or the background scan's: a program
    /// reinstalled since still had its task switched off. The Run-key repair
    /// and the tweaks look again; this one now does too.
    async fn settled_since_the_scan(&self, task: &TaskRef) -> Result<Option<String>, String> {
        let now = self.task_now(task).await?;
        Ok(match now {
            None => Some(format!(
                "'{}{}' is no longer registered. Nothing was changed.",
                task.path, task.name
            )),
            Some(now) if now.is_disabled() => Some(format!(
                "'{}{}' is disabled already. Nothing was changed.",
                task.path, task.name
            )),
            Some(now) if Self::missing_target(&now.execute, &*self.drive_type).is_none() => {
                Some(format!(
                    "The program of '{}{}' is there again ({}). The task was left on.",
                    task.path,
                    task.name,
                    now.execute.trim()
                ))
            }
            Some(_) => None,
        })
    }

    /// Re-verify a failing task before disabling it.
    async fn failing_settled_since_the_scan(
        &self,
        task: &TaskRef,
    ) -> Result<Option<String>, String> {
        let now = self.task_now(task).await?;
        Ok(match now {
            None => Some(format!(
                "'{}{}' is no longer registered. Nothing was changed.",
                task.path, task.name
            )),
            Some(now) if now.is_disabled() => Some(format!(
                "'{}{}' is disabled already. Nothing was changed.",
                task.path, task.name
            )),
            Some(now) if !now.last_run_failed() => Some(format!(
                "'{}{}' no longer reports a failed last run. The task was left on.",
                task.path, task.name
            )),
            Some(_) => None,
        })
    }

    /// Look up a task by issue id, dynamically falling back to querying the system
    /// if the in-memory cache is empty.
    async fn lookup_or_refresh(&self, issue_id: &str) -> Option<TaskRef> {
        if let Some(task) = self.lookup(issue_id) {
            return Some(task);
        }

        let _ = self.refresh_known_tasks().await;
        self.lookup(issue_id)
    }

    /// Toggle a task's `Enabled` flag literally via the `Schedule.Service` COM
    /// API (unlike `Disable-ScheduledTask` / `Enable-ScheduledTask`, which
    /// treat `[` and `]` in `-TaskPath` / `-TaskName` as PowerShell wildcards),
    /// then read the task's state back from the service.
    fn toggle_script(task: &TaskRef, enable: bool) -> String {
        let folder = com_folder_path(&task.path);
        let value = if enable { "$true" } else { "$false" };
        format!(
            concat!(
                "$ErrorActionPreference = 'Stop'; ",
                "$states = @{{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }}; ",
                "$service = New-Object -ComObject Schedule.Service; $service.Connect(); ",
                "$folder = $service.GetFolder({0}); ",
                "$task = $folder.GetTask({1}); ",
                "$task.Enabled = {2}; ",
                "$state = ''; ",
                "try {{ $after = $folder.GetTask({1}); $state = $states[[int]$after.State] }} catch {{ }}; ",
                "Write-Output \"WINMEDIC_TASK_STATE=$state\""
            ),
            ps_single_quoted(folder),
            ps_single_quoted(&task.name),
            value,
        )
    }

    fn disable_script(task: &TaskRef) -> String {
        Self::toggle_script(task, false)
    }

    /// Disable a task by its exact folder and name.
    ///
    /// Both values come from the system, not from WinMedic, so both go through
    /// [`ps_single_quoted`] — a task can be named by anyone who can create one,
    /// and this command frequently runs elevated.
    ///
    /// A task Windows protects (`UpdateOrchestrator\USO_UxBroker`, say)
    /// refuses with "access denied", and that is where it stops. Taking over
    /// its file in `System32\Tasks` with `takeown` and `icacls`, as this used
    /// to, changed the owner of a system file for good, without a word and
    /// without a way back.
    async fn disable_task(&self, task: &TaskRef) -> Result<String, String> {
        let script = Self::disable_script(task);

        let out = self
            .runner
            .run_powershell(&script, Duration::from_secs(25))
            .await?;

        if out.success {
            // A state the service would not report at all (the task was removed
            // meanwhile, or is unreadable from here) is not evidence of failure,
            // so only a state that positively contradicts the repair fails it.
            if let Some(state) = Self::parse_reported_state(&out.stdout)
                && !state.eq_ignore_ascii_case("Disabled")
            {
                return Err(format!(
                    "'{}{}' still reports state '{}' after disabling it. Windows accepted the command without applying it, which happens on tasks owned by TrustedInstaller — disable it from Task Scheduler, or leave it alone.",
                    task.path, task.name, state
                ));
            }
            return Ok(format!(
                "{TASK_MESSAGE_START}{}{}{SWITCHED_OFF_MESSAGE_END}",
                task.path, task.name
            ));
        }

        let detail = out.stderr.trim();
        let detail = if detail.is_empty() { NO_DETAIL } else { detail };
        Err(format!(
            "Could not disable '{}{}': {}. Windows protects some of its own tasks; those are best left alone.",
            task.path, task.name, detail
        ))
    }

    /// Switch on one of Windows' own tasks that WinMedic switched off, if
    /// that is still what it is: registered, disabled, and in the audit log
    /// as switched off by a repair here.
    ///
    /// Without a scan before it, every task has such an id (see
    /// [`Self::refresh_known_tasks`]). The log is what keeps this from
    /// switching on a task the user switched off.
    async fn switch_back_on(&self, task: &TaskRef) -> Result<String, String> {
        let full = format!("{}{}", task.path, task.name);
        let Some(now) = self.task_now(task).await? else {
            return Ok(format!(
                "'{full}' is no longer registered. Nothing was changed."
            ));
        };
        if !now.is_disabled() {
            return Ok(format!("'{full}' is on already. Nothing was changed."));
        }
        if now.owner() != TaskOwner::Windows
            || !self.switched_off().await.contains_key(&full.to_lowercase())
        {
            return Err(format!(
                "WinMedic's log does not say that it switched off '{full}'. The task was left off."
            ));
        }
        self.enable_task(task).await
    }

    /// Literal COM enable script for `task`, then its state for WinMedic to
    /// read. Folder and name are quoted as in [`Self::disable_task`].
    fn enable_script(task: &TaskRef) -> String {
        Self::toggle_script(task, true)
    }

    /// Enable a task by its exact folder and name, and read its state back
    /// as [`Self::disable_task`] does.
    async fn enable_task(&self, task: &TaskRef) -> Result<String, String> {
        let out = self
            .runner
            .run_powershell(&Self::enable_script(task), Duration::from_secs(25))
            .await?;
        if !out.success {
            let detail = out.stderr.trim();
            let detail = if detail.is_empty() { NO_DETAIL } else { detail };
            return Err(format!(
                "Could not switch '{}{}' back on: {}. It can be switched on in Task Scheduler.",
                task.path, task.name, detail
            ));
        }
        if let Some(state) = Self::parse_reported_state(&out.stdout)
            && state.eq_ignore_ascii_case("Disabled")
        {
            return Err(format!(
                "'{}{}' is still disabled after enabling it. Windows accepted the command without applying it; switch the task on in Task Scheduler.",
                task.path, task.name
            ));
        }
        Ok(format!(
            "{TASK_MESSAGE_START}{}{}{SWITCHED_ON_MESSAGE_END}",
            task.path, task.name
        ))
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for ScheduledTasksModule {
    fn id(&self) -> &'static str {
        "scheduled_tasks"
    }

    fn name(&self) -> &'static str {
        "Scheduled Tasks"
    }

    fn description(&self) -> &'static str {
        "Checks for scheduled tasks pointing at deleted programs, tasks whose last run failed, and Windows' own tasks an earlier WinMedic switched off"
    }

    fn icon(&self) -> &'static str {
        "[TSK]"
    }

    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        let mut issues = Vec::new();
        self.not_checked.clear();

        send_progress(
            &progress_tx,
            self.id(),
            15,
            "Reading the registered scheduled tasks...",
            Some("Task Scheduler: every task and its last result..."),
        )
        .await;

        let inventory = self
            .runner
            .query_powershell(TASK_INVENTORY_SCRIPT, Duration::from_secs(45))
            .await?;

        if !inventory.success && inventory.stdout.trim().is_empty() {
            let detail = inventory.stderr.trim();
            let detail = if detail.is_empty() { NO_DETAIL } else { detail };
            return Err(format!(
                "The scheduled task inventory could not be read: {}",
                detail
            ));
        }
        if !inventory.success {
            self.not_checked.push(PARTIAL_INVENTORY_NOT_CHECKED);
        }

        let tasks: Vec<ScheduledTask> = inventory
            .stdout
            .lines()
            .filter_map(Self::parse_task_line)
            .collect();

        send_progress(
            &progress_tx,
            self.id(),
            45,
            "Checking task targets...",
            Some(&format!("{} registered tasks read.", tasks.len())),
        )
        .await;

        // 1. Tasks whose program no longer exists.
        //
        // Tasks that are already switched off are skipped in both checks below.
        // Disabling is the only thing a repair here does, so re-reporting a
        // disabled task means reporting a finding the user has already dealt
        // with — and one no repair could ever clear, since neither the missing
        // program nor the recorded `LastTaskResult` changes by switching a task
        // off. That is what made these findings return on every single scan.
        let mut already_disabled = 0;
        let mut orphaned = 0;
        for task in &tasks {
            if task.is_disabled() {
                already_disabled += 1;
                continue;
            }
            let Some(missing) = Self::missing_target(&task.execute, &*self.drive_type) else {
                continue;
            };
            if task.is_known_retired_windows_task(&missing) {
                send_progress(
                    &progress_tx,
                    self.id(),
                    45,
                    "Checking task targets...",
                    Some(&format!(
                        "Not a finding: '{}' points at '{}', a retired Windows component that Microsoft removed while leaving the task registered.",
                        task.full_path(),
                        missing.display()
                    )),
                )
                .await;
                continue;
            }
            orphaned += 1;

            let full = task.full_path();
            let id = Self::issue_id("sched_orphaned", &full);
            self.remember(&id, task);

            let title = format!(
                "Scheduled task points at a deleted program: '{}'",
                task.name
            );
            let details = format!(
                "Task: {}\nState: {}\nAction: {}\nResolved target (missing): {}",
                full,
                task.state,
                task.execute,
                missing.display()
            );
            if task.owner() == TaskOwner::Windows {
                issues.push(
                    Issue::new(
                        id,
                        self.id(),
                        title,
                        "Scheduled Tasks",
                        Severity::Warning,
                        RiskScore::Low,
                        format!(
                            "The task '{}' launches '{}', which does not exist. It is one of Windows' own tasks, so WinMedic leaves it on.",
                            full,
                            missing.display()
                        ),
                        details,
                        "If the program belongs to Windows, System Integrity's repair (DISM, SFC) can put it back",
                        Vec::new(),
                    )
                    .with_advice_only(),
                );
                continue;
            }
            issues.push(
                Issue::new(
                    id,
                    self.id(),
                    title,
                    "Scheduled Tasks",
                    Severity::Warning,
                    // Reversible with one command and touching nothing but this one
                    // task's enabled flag, but it does stop something the machine
                    // was configured to run.
                    RiskScore::Medium,
                    format!(
                        "The task '{}' launches '{}', which does not exist. Every trigger it fires on now ends in an error, and the leftover usually belongs to software that was uninstalled.",
                        full,
                        missing.display()
                    ),
                    details,
                    "Disable the task (reversible in Task Scheduler); nothing is deleted",
                    vec![format!(
                        "Disable scheduled task '{}' via Task Scheduler (Schedule.Service)",
                        full
                    )],
                )
                .with_benefit(RepairBenefit::Leftovers)
                .with_pace(RepairPace::Quick),
            );
        }

        send_progress(
            &progress_tx,
            self.id(),
            75,
            "Checking the last run results...",
            Some(&format!("{} tasks with a missing target found.", orphaned)),
        )
        .await;

        // 2. Tasks whose last run failed. Reported separately from the orphans:
        //    a task that fails while its program is still installed may well be
        //    something the user wants repaired rather than switched off.
        let mut failing = 0;
        let mut left_to_their_owner = 0;
        for task in &tasks {
            if task.is_disabled() {
                continue;
            }
            if !task.last_run_failed() {
                continue;
            }
            // Already reported above, with a more specific explanation.
            if Self::missing_target(&task.execute, &*self.drive_type).is_some() {
                continue;
            }
            // A failing task of Windows or of Office is no finding. WinMedic
            // leaves it on: switched off, Windows' upkeep stops (#172), and
            // Office switches its own back on with every update (#171). So
            // there was nothing to repair and nothing for the user to do,
            // and Windows rarely resets a task's last result: a dozen such
            // findings stayed for good, each two points off the health score
            // (#259). It is named in the scan's log instead.
            let owner = match task.owner() {
                TaskOwner::Windows => Some("Windows"),
                TaskOwner::Office => Some("Office"),
                TaskOwner::Other => None,
            };
            if let Some(owner) = owner {
                left_to_their_owner += 1;
                send_progress(
                    &progress_tx,
                    self.id(),
                    75,
                    "Checking the last run results...",
                    Some(&format!(
                        "Not a finding: '{}', a task of {owner} itself, ended its last run with 0x{:X}.",
                        task.full_path(),
                        task.last_result.unwrap_or_default()
                    )),
                )
                .await;
                continue;
            }
            failing += 1;

            let full = task.full_path();
            let id = Self::issue_id("sched_failing", &full);
            self.remember(&id, task);

            let code = task.last_result.unwrap_or_default();
            let repeatedly = task.missed_runs > 0;
            let missed_clause = if repeatedly {
                format!(" and has missed {} scheduled run(s)", task.missed_runs)
            } else {
                String::new()
            };

            let title = format!(
                "Scheduled task '{}' last run failed (0x{:X})",
                task.name, code
            );
            let severity = if repeatedly {
                Severity::Warning
            } else {
                Severity::Info
            };
            // Not "its program is still installed": a task whose action is a
            // COM handler has no program, and one started by name is looked
            // up through PATH, which this module does not do.
            let failed = format!(
                "The task '{}' ended its last run with 0x{:X}{}.",
                full, code, missed_clause
            );
            let details = format!(
                "Task: {}\nState: {}\nAction: {}\nLastTaskResult: {} (0x{:X})\nNumberOfMissedRuns: {}",
                full,
                task.state,
                if task.execute.is_empty() {
                    "(no program)"
                } else {
                    &task.execute
                },
                code,
                code,
                task.missed_runs
            );
            let mut issue = Issue::new(
                id,
                self.id(),
                title,
                "Scheduled Tasks",
                severity,
                RiskScore::Medium,
                failed,
                details,
                "Check the task in Task Scheduler. Disabling it stops its runs without deleting it; an update of its software may switch it back on",
                vec![format!(
                    "Disable scheduled task '{}' via Task Scheduler (Schedule.Service)",
                    full
                )],
            )
            .with_pace(RepairPace::Quick);
            // A failing task is a judgement call in a way a task pointing at a
            // deleted binary is not, so `--auto-fix` never switches one off on
            // its own; the user has to tick it deliberately.
            issue.is_selected = false;
            issues.push(issue);
        }

        // 3. Windows' own tasks that WinMedic switched off. Up to 0.9.0 that
        //    was the only repair for a task that failed, Windows' own
        //    included, and the two checks above skip a disabled task: what
        //    those versions switched off stayed off, and nothing said so
        //    (#217). A task the audit log does not name is the user's or
        //    another tool's doing and is left alone.
        let switched_off = self.switched_off().await;
        let mut to_switch_on = 0;
        for task in &tasks {
            if !task.is_disabled() || task.owner() != TaskOwner::Windows {
                continue;
            }
            let full = task.full_path();
            let Some(day) = switched_off.get(&full.to_lowercase()) else {
                continue;
            };
            // Windows registers some tasks for a program it does not ship.
            // Switched back on, such a task only fails at every trigger and
            // becomes the advice above, for good: no finding, but the log
            // says so.
            if let Some(missing) = Self::missing_target(&task.execute, &*self.drive_type) {
                send_progress(
                    &progress_tx,
                    self.id(),
                    90,
                    "Checking what WinMedic switched off...",
                    Some(&format!(
                        "Not a finding: WinMedic switched off '{full}' on {day}, but its program '{}' does not exist, so switched back on it would only fail.",
                        missing.display()
                    )),
                )
                .await;
                continue;
            }
            to_switch_on += 1;

            let id = Self::issue_id("sched_reenable", &full);
            self.remember(&id, task);
            issues.push(
                Issue::new(
                    id,
                    self.id(),
                    format!("WinMedic switched off Windows' own task '{}'", task.name),
                    "Scheduled Tasks",
                    Severity::Warning,
                    // It puts back what Windows set up itself.
                    RiskScore::Low,
                    format!(
                        "WinMedic switched off '{full}' on {day}. Versions up to 0.9.0 did that to Windows' own tasks too. While it is off, the upkeep it does stops."
                    ),
                    format!(
                        "Task: {full}\nState: {}\nAction: {}\nSwitched off by WinMedic: {day} (audit log)",
                        task.state,
                        if task.execute.is_empty() {
                            "(no program)"
                        } else {
                            &task.execute
                        },
                    ),
                    "Switch the task back on",
                    vec![format!(
                        "Enable scheduled task '{}' via Task Scheduler (Schedule.Service)",
                        full
                    )],
                )
                .with_benefit(RepairBenefit::WindowsParts)
                .with_pace(RepairPace::Quick),
            );
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Scheduled task diagnostics complete",
            Some(&format!(
                "{} tasks checked: {} with a missing target, {} with a failed last run, {} of Windows' or Office's own with a failed last run (not reported), {} already disabled (skipped), {} of them Windows' own that WinMedic switched off.",
                tasks.len(),
                orphaned,
                failing,
                left_to_their_owner,
                already_disabled,
                to_switch_on
            )),
        )
        .await;

        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        _progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let switches_on = issue_id.starts_with("sched_reenable_");
        if !switches_on
            && !issue_id.starts_with("sched_orphaned_")
            && !issue_id.starts_with("sched_failing_")
        {
            return Err(format!("Unknown issue id: {}", issue_id));
        }

        let Some(task) = self.lookup_or_refresh(issue_id).await else {
            return Err(format!(
                "No scheduled task is on record for '{}'. Run the scan again before repairing.",
                issue_id
            ));
        };

        if switches_on {
            return self.switch_back_on(&task).await;
        }

        // The scan offers no repair for these. A finding saved by an older
        // WinMedic may still be ticked, and must not switch one off either.
        match TaskOwner::of(&task.path, &task.name) {
            TaskOwner::Windows => {
                return Err(format!(
                    "'{}{}' is one of Windows' own tasks. WinMedic does not switch those off.",
                    task.path, task.name
                ));
            }
            // One whose program is gone may still be switched off: once
            // Office is uninstalled, nothing registers it again.
            TaskOwner::Office if issue_id.starts_with("sched_failing_") => {
                return Err(format!(
                    "'{}{}' belongs to Office, which switches it back on with its next update. WinMedic leaves it on.",
                    task.path, task.name
                ));
            }
            TaskOwner::Office | TaskOwner::Other => {}
        }

        if issue_id.starts_with("sched_orphaned_")
            && let Some(settled) = self.settled_since_the_scan(&task).await?
        {
            return Ok(settled);
        }

        if issue_id.starts_with("sched_failing_")
            && let Some(settled) = self.failing_settled_since_the_scan(&task).await?
        {
            return Ok(settled);
        }

        self.disable_task(&task).await
    }
}

#[cfg(test)]
#[path = "scheduled_tasks_tests.rs"]
mod tests;
