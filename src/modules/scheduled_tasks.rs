//! Scheduled task diagnostics. Disables orphaned or failing tasks rather than
//! deleting them, because Task Scheduler metadata cannot be restored from `.reg`.

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RiskScore, Severity};
use crate::modules::shell_folders::expand_percent_vars;
use crate::modules::{DiagnosticModule, FixProgress, ModuleProgress, send_progress};
use crate::safety::audit::{AuditEntry, AuditLogger};
use crate::utils::cmd::{
    CmdOutput, CommandRunner, SystemCommandRunner, parse_ps_json, ps_json_script, ps_single_quoted,
};
use crate::utils::system_info::{DriveTypeSource, is_gone, on_fixed_drive, real_drive_type};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

macro_rules! ps_connect {
    () => {
        concat!(
            "$states = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }; ",
            "$service = New-Object -ComObject Schedule.Service; $service.Connect(); ",
        )
    };
}
// Emit one JSON object per task via COM (`Schedule.Service`), avoiding WMI's per-task overhead.
macro_rules! task_obj_ps {
    () => {
        concat!(
            "$exec = ''; $state = ''; $result = $null; $missed = 0; ",
            "try { foreach ($a in $t.Definition.Actions) { if ($a.Type -eq 0 -and $a.Path) { $exec = [string]$a.Path; break } } } catch { }; ",
            "try { $s = $t.State; if ($null -ne $s) { $state = $states[[int]$s] } } catch { }; ",
            "try { $r = $t.LastTaskResult; if ($null -ne $r) { $result = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$r), 0) } } catch { }; ",
            "try { $m = $t.NumberOfMissedRuns; if ($null -ne $m) { $missed = [uint32]$m } } catch { }; ",
            "[PSCustomObject]@{ path = $path; name = [string]$t.Name; state = $state; last_result = $result; missed_runs = $missed; execute = $exec }",
        )
    };
}
const TASK_INVENTORY_SCRIPT: &str = concat!(
    ps_connect!(),
    "$folders = [System.Collections.Generic.Queue[object]]::new(); $folders.Enqueue($service.GetFolder('\\')); ",
    "while ($folders.Count) { $folder = $folders.Dequeue(); ",
    "try { foreach ($sub in $folder.GetFolders(0)) { $folders.Enqueue($sub) } } catch { }; ",
    "$path = if ($folder.Path -eq '\\') { '\\' } else { $folder.Path + '\\' }; ",
    "try { $tasks = $folder.GetTasks(1) } catch { continue }; ",
    "foreach ($t in $tasks) { ",
    task_obj_ps!(),
    " } }",
);
const PARTIAL_INVENTORY_NOT_CHECKED: &str =
    "Some scheduled tasks could not be read: Task Scheduler reported an error while listing them.";
const IMPLICIT_EXTS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];
const NO_DETAIL: &str = "PowerShell reported no detail";
const STATE_MARKER: &str = "WINMEDIC_TASK_STATE=";
const WIN_FOLDER: &str = r"\Microsoft\Windows\";
const USO_FOLDER: &str = r"\Microsoft\Windows\UpdateOrchestrator\";
const OFFICE_FOLDER: &str = r"\Microsoft\Office\";
const EXPLORER_TASK: &str = "CreateExplorerShellUnelevatedTask";
const SERVICE_ALREADY_RUNNING: i64 = 1056; // `sc.exe` exit code when already up.
const BENIGN_TASK_RESULTS: &[i64] = &[0, 267008, 267009, 267010, 267011, 267012, 267014, 267045]; // `SCHED_S_*` states.
const MACHINE_WIDE_VARS: &str = "SystemRoot windir SystemDrive ProgramFiles ProgramFiles(x86) ProgramW6432 CommonProgramFiles CommonProgramFiles(x86) CommonProgramW6432 ProgramData ALLUSERSPROFILE PUBLIC";
const TASK_MESSAGE_START: &str = "Scheduled task '";
const SWITCHED_OFF_MESSAGE_END: &str =
    "' disabled. Re-enable it at any time with 'Enable-ScheduledTask'.";
const SWITCHED_ON_MESSAGE_END: &str = "' switched back on.";
const M_TGT: &str = "Checking task targets...";
const M_RES: &str = "Checking the last run results...";

fn com_path(p: &str) -> &str {
    let t = p.trim_end_matches('\\');
    if t.is_empty() { r"\" } else { t }
}
fn err_detail(out: &CmdOutput) -> &str {
    let t = out.error_detail();
    if t.is_empty() { NO_DETAIL } else { t }
}
fn has_prefix(p: &str, f: &str) -> bool {
    p.get(..f.len()).is_some_and(|h| h.eq_ignore_ascii_case(f))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskOwner {
    Windows,
    Office,
    Other,
}
impl TaskOwner {
    fn of(path: &str, name: &str) -> Self {
        if has_prefix(path, WIN_FOLDER)
            || (path == r"\" && name.eq_ignore_ascii_case(EXPLORER_TASK))
        {
            Self::Windows
        } else if has_prefix(path, OFFICE_FOLDER) {
            Self::Office
        } else {
            Self::Other
        }
    }
}

/// Tasks WinMedic itself disabled and has not since re-enabled, keyed by lowercase full path.
fn switched_off_by_winmedic(entries: &[AuditEntry]) -> HashMap<String, String> {
    let mut off = HashMap::new();
    for e in entries {
        if e.action_type != "FIX" || e.module_id != "scheduled_tasks" || e.status != "SUCCESS" {
            continue;
        }
        let Some(r) = e.details.strip_prefix(TASK_MESSAGE_START) else {
            continue;
        };
        if let Some(t) = r.strip_suffix(SWITCHED_OFF_MESSAGE_END) {
            let day = e.timestamp.get(..10).unwrap_or(&e.timestamp);
            off.insert(t.to_lowercase(), day.into());
        } else if let Some(t) = r.strip_suffix(SWITCHED_ON_MESSAGE_END) {
            off.remove(&t.to_lowercase());
        }
    }
    off
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
struct ScheduledTask {
    path: String,
    name: String,
    state: String,
    last_result: Option<i64>,
    missed_runs: u32,
    execute: String,
}
impl ScheduledTask {
    fn full_path(&self) -> String {
        format!("{}{}", self.path, self.name)
    }
    fn owner(&self) -> TaskOwner {
        TaskOwner::of(&self.path, &self.name)
    }
    fn is_disabled(&self) -> bool {
        self.state.trim().eq_ignore_ascii_case("Disabled")
    }
    fn runs_sc(&self) -> bool {
        let p = self.execute.trim().trim_matches('"');
        let f = p.rsplit(['\\', '/']).next().unwrap_or(p);
        f.eq_ignore_ascii_case("sc.exe") || f.eq_ignore_ascii_case("sc")
    }
    /// True only for real failures; ignores `SCHED_S_*`, `01` info codes, and non-error COM HRESULTs.
    fn last_run_failed(&self) -> bool {
        let Some(r) = self.last_result else {
            return false;
        };
        let benign = BENIGN_TASK_RESULTS.contains(&r);
        if benign || (r == SERVICE_ALREADY_RUNNING && self.runs_sc()) {
            return false;
        }
        let code = r as u32;
        code >> 30 != 0b01 && (!self.execute.trim().is_empty() || code & 0x8000_0000 != 0)
    }
    // Windows 11 retired `MusNotification.exe` while leaving inbox UpdateOrchestrator tasks registered.
    fn is_known_retired_windows_task(&self, missing: &Path) -> bool {
        let f = missing.file_name().and_then(|n| n.to_str());
        self.owner() == TaskOwner::Windows
            && has_prefix(&self.path, USO_FOLDER)
            && f.is_some_and(|n| n.eq_ignore_ascii_case("MusNotification.exe"))
    }
}

/// Exact folder/name pair remembered from scan because issue IDs are lossy slugs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskRef {
    path: String,
    name: String,
}
async fn log(tx: &Option<Sender<ModuleProgress>>, pct: u8, msg: &str, d: &str) {
    send_progress(tx, "scheduled_tasks", pct, msg, Some(d)).await;
}
enum Kind<'a> {
    Orphan(&'a Path, bool),
    Failing(i64),
    Reenable(&'a str),
}

fn build_issue(id: String, t: &ScheduledTask, kind: Kind<'_>) -> Issue {
    let (full, name, mr) = (t.full_path(), &t.name, t.missed_runs);
    let act = if t.execute.is_empty() {
        "(no program)"
    } else {
        &t.execute
    };
    let base = format!("Task: {full}\nState: {}\nAction: {act}", t.state);
    let st = |v| {
        vec![format!(
            "{v} scheduled task '{full}' via Task Scheduler (Schedule.Service)"
        )]
    };
    let mut i = Issue::new(
        id,
        "scheduled_tasks",
        "",
        "Scheduled Tasks",
        Severity::Warning,
        RiskScore::Medium,
        "",
        base,
        "",
        vec![],
    );
    let fix_k = crate::utils::usage_data::fix_kind(&i.id);
    i = i
        .with_repair_phase(crate::engine::issue::RepairPhase::PoliciesAndServices)
        .with_fix_kind(fix_k);
    match kind {
        Kind::Orphan(m, win) => {
            let md = m.display();
            i.title = format!("Scheduled task points at a deleted program: '{name}'");
            i.technical_details = format!(
                "Task: {full}\nState: {}\nAction: {}\nResolved target (missing): {md}",
                t.state, t.execute
            );
            if win {
                i.risk_score = RiskScore::Low;
                i.description = format!(
                    "The task '{full}' launches '{md}', which does not exist. It is one of Windows' own tasks, so WinMedic leaves it on."
                );
                i.recommended_fix = "If the program belongs to Windows, System Integrity's repair (DISM, SFC) can put it back".into();
                return i.with_advice_only();
            }
            i.description = format!(
                "The task '{full}' launches '{md}', which does not exist. Every trigger it fires on now ends in an error, and the leftover usually belongs to software that was uninstalled."
            );
            i.recommended_fix =
                "Disable the task (reversible in Task Scheduler); nothing is deleted".into();
            i.fix_steps = st("Disable");
            i.with_benefit(RepairBenefit::Leftovers)
                .with_pace(RepairPace::Quick)
        }
        Kind::Failing(code) => {
            let miss = if mr > 0 {
                format!(" and has missed {mr} scheduled run(s)")
            } else {
                String::new()
            };
            i.severity = if mr > 0 {
                Severity::Warning
            } else {
                Severity::Info
            };
            i.title = format!("Scheduled task '{name}' last run failed (0x{code:X})");
            i.description = format!("The task '{full}' ended its last run with 0x{code:X}{miss}.");
            i.technical_details.push_str(&format!(
                "\nLastTaskResult: {code} (0x{code:X})\nNumberOfMissedRuns: {mr}"
            ));
            i.recommended_fix = "Check the task in Task Scheduler. Disabling it stops its runs without deleting it; an update of its software may switch it back on".into();
            (i.fix_steps, i.is_selected) = (st("Disable"), false);
            i.with_pace(RepairPace::Quick)
        }
        Kind::Reenable(day) => {
            i.risk_score = RiskScore::Low;
            i.title = format!("WinMedic switched off Windows' own task '{name}'");
            i.description = format!(
                "WinMedic switched off '{full}' on {day}. Versions up to 0.9.0 did that to Windows' own tasks too. While it is off, the upkeep it does stops."
            );
            i.technical_details
                .push_str(&format!("\nSwitched off by WinMedic: {day} (audit log)"));
            (i.recommended_fix, i.fix_steps) = ("Switch the task back on".into(), st("Enable"));
            i.with_benefit(RepairBenefit::WindowsParts)
                .with_pace(RepairPace::Quick)
        }
    }
}

pub struct ScheduledTasksModule {
    runner: Arc<dyn CommandRunner>,
    known_tasks: Arc<Mutex<HashMap<String, TaskRef>>>,
    drive_type: DriveTypeSource,
    history: AuditLogger, // Inert unless `reading_history` opts into a real audit log.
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
            known_tasks: Default::default(),
            drive_type: real_drive_type(),
            history: AuditLogger::inert(),
            not_checked: Default::default(),
        }
    }
    pub fn reading_history(mut self, h: AuditLogger) -> Self {
        self.history = h;
        self
    }
    pub fn with_drive_type(mut self, d: DriveTypeSource) -> Self {
        self.drive_type = d;
        self
    }

    // Leave per-user or unset `%VAR%` intact so elevated scans never resolve another user's profile.
    fn expand_env_vars(raw: &str) -> String {
        expand_percent_vars(raw, true, |v| {
            let shared = MACHINE_WIDE_VARS
                .split(' ')
                .any(|n| n.eq_ignore_ascii_case(v));
            Some(
                std::env::var(v)
                    .ok()
                    .filter(|_| shared)
                    .unwrap_or_else(|| format!("%{v}%")),
            )
        })
        .unwrap_or_else(|| raw.into())
    }
    /// Returns the missing absolute fixed-drive target, or `None` when unresolved/ambiguous.
    fn missing_target(execute: &str, drive_type: &dyn Fn(char) -> u32) -> Option<PathBuf> {
        let raw = execute.trim().trim_matches('"').trim();
        let exp = (!raw.is_empty()).then(|| Self::expand_env_vars(raw))?;
        let cleaned = exp.trim().trim_matches('"');
        let path = PathBuf::from(cleaned);
        // `%` is legal on NTFS, so unexpanded variables must short-circuit before `try_exists`.
        if exp.contains('%') || !path.is_absolute() || !on_fixed_drive(&path, drive_type) {
            return None;
        }
        let exts = IMPLICIT_EXTS
            .iter()
            .map(|e| PathBuf::from(format!("{cleaned}{e}")));
        let ext_gone = path.extension().is_some() || exts.into_iter().all(|c| is_gone(&c));
        (is_gone(&path) && ext_gone).then_some(path)
    }
    fn issue_id(prefix: &str, full: &str) -> String {
        let map = |c: char| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        };
        let mut slug: String = full.chars().map(map).collect();
        slug.truncate(48);
        let s = slug.trim_matches('_');
        let h: String = Sha256::digest(full.as_bytes())[..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if s.is_empty() {
            format!("{prefix}_{h}")
        } else {
            format!("{prefix}_{s}_{h}")
        }
    }
    fn remember(&self, id: &str, t: &ScheduledTask) {
        if let Ok(mut k) = self.known_tasks.lock() {
            k.insert(
                id.into(),
                TaskRef {
                    path: t.path.clone(),
                    name: t.name.clone(),
                },
            );
        }
    }
    fn lookup(&self, id: &str) -> Option<TaskRef> {
        self.known_tasks.lock().ok()?.get(id).cloned()
    }
    fn parse_reported_state(s: &str) -> Option<String> {
        s.lines()
            .find_map(|l| l.trim().strip_prefix(STATE_MARKER))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Into::into)
    }
    async fn fetch_inventory(&self) -> Result<(Vec<ScheduledTask>, bool), String> {
        let ps = ps_json_script(TASK_INVENTORY_SCRIPT);
        // Generous budget for 200+ COM tasks + ConvertTo-Json under heavy concurrent scan/Defender load.
        let out = self
            .runner
            .query_powershell(&ps, Duration::from_secs(90))
            .await?;
        if !out.success && out.stdout.trim().is_empty() {
            let d = err_detail(&out);
            return Err(format!(
                "The scheduled task inventory could not be read: {d}"
            ));
        }
        let mut tasks = parse_ps_json::<Vec<ScheduledTask>>(&out.stdout)?;
        tasks.retain(|t| !t.name.is_empty());
        Ok((tasks, !out.success))
    }
    async fn refresh_known_tasks(&self) -> Result<(), String> {
        let (tasks, _) = self.fetch_inventory().await?;
        if let Ok(mut k) = self.known_tasks.lock() {
            for t in tasks {
                let (full, r) = (
                    t.full_path(),
                    TaskRef {
                        path: t.path,
                        name: t.name,
                    },
                );
                for p in ["sched_orphaned", "sched_failing", "sched_reenable"] {
                    k.insert(Self::issue_id(p, &full), r.clone());
                }
            }
        }
        Ok(())
    }
    fn single_task_script(task: &TaskRef) -> String {
        let mid = format!(
            concat!(
                "try {{ $t = $service.GetFolder({0}).GetTask({1}) }} catch {{ ",
                "$e = $_.Exception; while ($e.InnerException) {{ $e = $e.InnerException }}; ",
                "if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException] ",
                "-or $e.HResult -eq -2147024894 -or $e.HResult -eq -2147024893) {{ exit 0 }}; ",
                "[Console]::Error.WriteLine($e.Message); exit 1 }}; $path = {2}; ",
            ),
            ps_single_quoted(com_path(&task.path)),
            ps_single_quoted(&task.name),
            ps_single_quoted(&task.path),
        );
        format!(
            "$ErrorActionPreference = 'Stop'; {}{mid}{}",
            ps_connect!(),
            task_obj_ps!()
        )
    }
    async fn task_now(&self, task: &TaskRef) -> Result<Option<ScheduledTask>, String> {
        let sc = Self::single_task_script(task);
        let ts = self
            .runner
            .ps_json::<Vec<ScheduledTask>>(&sc, Duration::from_secs(20))
            .await
            .map_err(|e| format!("The task could not be read again ({e}). Nothing was changed."))?;
        Ok(ts
            .into_iter()
            .find(|n| !n.name.is_empty() && n.path == task.path && n.name == task.name))
    }
    async fn switched_off(&self) -> HashMap<String, String> {
        if !self.history.is_live() {
            return HashMap::new();
        }
        let h = self.history.clone();
        tokio::task::spawn_blocking(move || {
            switched_off_by_winmedic(&h.history_mentioning(TASK_MESSAGE_START))
        })
        .await
        .unwrap_or_default()
    }
    // Use COM directly because `Disable-ScheduledTask`/`Enable-ScheduledTask` treat `[` and `]` as wildcards.
    fn toggle_script(task: &TaskRef, enable: bool) -> String {
        let val = if enable { "$true" } else { "$false" };
        let body = format!(
            concat!(
                "$folder = $service.GetFolder({0}); $task = $folder.GetTask({1}); $task.Enabled = {2}; $state = ''; ",
                "try {{ $after = $folder.GetTask({1}); $state = $states[[int]$after.State] }} catch {{ }}; ",
                "Write-Output \"WINMEDIC_TASK_STATE=$state\"",
            ),
            ps_single_quoted(com_path(&task.path)),
            ps_single_quoted(&task.name),
            val,
        );
        format!("$ErrorActionPreference = 'Stop'; {}{body}", ps_connect!())
    }
    #[cfg(test)]
    fn disable_script(t: &TaskRef) -> String {
        Self::toggle_script(t, false)
    }
    #[cfg(test)]
    fn enable_script(t: &TaskRef) -> String {
        Self::toggle_script(t, true)
    }
    // Never use `takeown`/`icacls` on `System32\Tasks`; read state back because protected tasks can exit 0 silently.
    async fn toggle_task(&self, task: &TaskRef, enable: bool) -> Result<String, String> {
        let sc = Self::toggle_script(task, enable);
        let out = self
            .runner
            .run_powershell(&sc, Duration::from_secs(25))
            .await?;
        let full = format!("{}{}", task.path, task.name);
        if !out.success {
            let d = err_detail(&out);
            let msg = if enable {
                format!(
                    "Could not switch '{full}' back on: {d}. It can be switched on in Task Scheduler."
                )
            } else {
                format!(
                    "Could not disable '{full}': {d}. Windows protects some of its own tasks; those are best left alone."
                )
            };
            return Err(msg);
        }
        if let Some(st) = Self::parse_reported_state(&out.stdout) {
            let off = st.eq_ignore_ascii_case("Disabled");
            if enable && off {
                return Err(format!(
                    "'{full}' is still disabled after enabling it. Windows accepted the command without applying it; switch the task on in Task Scheduler."
                ));
            }
            if !enable && !off {
                return Err(format!(
                    "'{full}' still reports state '{st}' after disabling it. Windows accepted the command without applying it, which happens on tasks owned by TrustedInstaller — disable it from Task Scheduler, or leave it alone."
                ));
            }
        }
        let end = if enable {
            SWITCHED_ON_MESSAGE_END
        } else {
            SWITCHED_OFF_MESSAGE_END
        };
        Ok(format!("{TASK_MESSAGE_START}{full}{end}"))
    }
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
        self.toggle_task(task, true).await
    }
    fn emit(&self, pfx: &str, t: &ScheduledTask, k: Kind<'_>, out: &mut Vec<Issue>) {
        let id = Self::issue_id(pfx, &t.full_path());
        self.remember(&id, t);
        out.push(build_issue(id, t, k));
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

    async fn scan(&self, tx: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
        let (mut issues, mut failing) = (Vec::new(), Vec::new());
        self.not_checked.clear();
        log(
            &tx,
            15,
            "Reading the registered scheduled tasks...",
            "Task Scheduler...",
        )
        .await;
        let (tasks, partial) = self.fetch_inventory().await?;
        if partial {
            self.not_checked.push(PARTIAL_INVENTORY_NOT_CHECKED);
        }
        let n = tasks.len();
        log(&tx, 45, M_TGT, &format!("{n} registered tasks read.")).await;
        let (mut dis, mut orph, mut fail, mut skip, mut re) = (0, 0, 0, 0, 0);
        let off = self.switched_off().await;
        for t in &tasks {
            let (miss, full) = (
                Self::missing_target(&t.execute, &*self.drive_type),
                t.full_path(),
            );
            if t.is_disabled() {
                dis += 1;
                if t.owner() == TaskOwner::Windows
                    && let Some(day) = off.get(&full.to_lowercase())
                {
                    if let Some(m) = miss {
                        let d = format!(
                            "Not a finding: '{full}' off since {day}, '{}' missing.",
                            m.display()
                        );
                        log(&tx, 90, "Checking what WinMedic switched off...", &d).await;
                    } else {
                        re += 1;
                        self.emit("sched_reenable", t, Kind::Reenable(day), &mut issues);
                    }
                }
            } else if let Some(m) = miss {
                if t.is_known_retired_windows_task(&m) {
                    let d = format!("Not a finding: '{full}' -> retired '{}'.", m.display());
                    log(&tx, 45, M_TGT, &d).await;
                } else {
                    orph += 1;
                    self.emit(
                        "sched_orphaned",
                        t,
                        Kind::Orphan(&m, t.owner() == TaskOwner::Windows),
                        &mut issues,
                    );
                }
            } else if t.last_run_failed() {
                failing.push(t);
            }
        }
        log(
            &tx,
            75,
            M_RES,
            &format!("{orph} tasks with a missing target found."),
        )
        .await;
        for t in failing {
            // Skip Windows/Office tasks: disabling halts OS upkeep or gets undone by updates.
            let c = t.last_result.unwrap_or_default();
            let who = match t.owner() {
                TaskOwner::Windows => "Windows",
                TaskOwner::Office => "Office",
                TaskOwner::Other => {
                    fail += 1;
                    self.emit("sched_failing", t, Kind::Failing(c), &mut issues);
                    continue;
                }
            };
            skip += 1;
            let d = format!(
                "Not a finding: '{who}' task '{}' ended 0x{c:X}.",
                t.full_path()
            );
            log(&tx, 75, M_RES, &d).await;
        }
        let sum = format!(
            "{n} tasks: {orph} missing target, {fail} failed, {skip} owner-skipped, {dis} disabled, {re} to re-enable."
        );
        log(&tx, 100, "Scheduled task diagnostics complete", &sum).await;
        Ok(issues)
    }

    async fn fix(&self, id: &str, _tx: Option<Sender<FixProgress>>) -> Result<String, String> {
        let (re, orph, fail) = (
            id.starts_with("sched_reenable_"),
            id.starts_with("sched_orphaned_"),
            id.starts_with("sched_failing_"),
        );
        if !re && !orph && !fail {
            return Err(format!("Unknown issue id: {id}"));
        }
        let task = match self.lookup(id) {
            Some(t) => t,
            None => {
                let _ = self.refresh_known_tasks().await;
                self.lookup(id).ok_or_else(|| format!("No scheduled task is on record for '{id}'. Run the scan again before repairing."))?
            }
        };
        if re {
            return self.switch_back_on(&task).await;
        }
        let full = format!("{}{}", task.path, task.name);
        match (TaskOwner::of(&task.path, &task.name), fail) {
            (TaskOwner::Windows, _) => {
                return Err(format!(
                    "'{full}' is one of Windows' own tasks. WinMedic does not switch those off."
                ));
            }
            // Orphaned Office tasks may be disabled (Office may be uninstalled); failing ones revert on update.
            (TaskOwner::Office, true) => {
                return Err(format!(
                    "'{full}' belongs to Office, which switches it back on with its next update. WinMedic leaves it on."
                ));
            }
            _ => {}
        }
        match self.task_now(&task).await? {
            None => Ok(format!(
                "'{full}' is no longer registered. Nothing was changed."
            )),
            Some(n) if n.is_disabled() => Ok(format!(
                "'{full}' is disabled already. Nothing was changed."
            )),
            Some(n) if orph && Self::missing_target(&n.execute, &*self.drive_type).is_none() => {
                Ok(format!(
                    "The program of '{full}' is there again ({}). The task was left on.",
                    n.execute.trim()
                ))
            }
            Some(n) if fail && !n.last_run_failed() => Ok(format!(
                "'{full}' no longer reports a failed last run. The task was left on."
            )),
            Some(_) => self.toggle_task(&task, false).await,
        }
    }
}

#[cfg(test)]
#[path = "scheduled_tasks_tests.rs"]
mod tests;
