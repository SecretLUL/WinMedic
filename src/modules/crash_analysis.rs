use crate::engine::issue::{Issue, RepairPace, RiskScore, Severity};
use crate::modules::crash_timeline::{self, Change};
use crate::modules::event_log::{
    last_passed_memory_test, memory_test_finding, schedule_memory_test,
};
use crate::modules::shell_extensions;
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::restore_point::{self, RestorePoint};
use crate::utils::cmd::{
    CommandRunner, SystemCommandRunner, parse_ps_json, ps_json_script, ps_single_quoted,
    windows_root,
};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{
    EventRecord, MSI_PROVIDER, SCM_PROVIDER, WU_PROVIDER, event_query, logged_at, parse_events,
    read_events, system_log_query, xpath_time,
};
use crate::utils::registry::{
    InMemoryRegistryStore, RegistryStore, SafeRegistry, WindowsRegistryStore,
};
use chrono::{DateTime, Local, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

const STALE_DUMP_THRESHOLD: usize = 5;
// Younger dumps are kept as crash-analysis evidence so BSOD findings do not vanish.
const DUMP_EVIDENCE_DAYS: u64 = crash_timeline::SERIES_DAYS as u64;
const DUMP_HEADER_BYTES: u64 = 4096;
const KERNEL_POWER_PROVIDER: &str = "Microsoft-Windows-Kernel-Power";
// Current Windows logs Event 1001 under WER-SystemErrorReporting; legacy systems used BugCheck.
const BUGCHECK_PROVIDERS: [&str; 2] = ["Microsoft-Windows-WER-SystemErrorReporting", "BugCheck"];
const OLDEST_SYSTEM_EVENT: [&str; 5] = ["qe", "System", "/c:1", "/rd:false", "/f:xml"];
const OLDEST_APPLICATION_EVENT: [&str; 5] = ["qe", "Application", "/c:1", "/rd:false", "/f:xml"];

const EXPLORER_NOT_CHECKED: &str =
    "Explorer's crashes were not checked: the event log could not be read.";
const GPU_TDR_NOT_CHECKED: &str =
    "GPU driver resets (Display Event 4101) were not checked: the event log could not be read.";
const CPU_THROTTLE_NOT_CHECKED: &str =
    "Firmware/thermal CPU throttling (Event 37) was not checked: the event log could not be read.";
const CPU_POWER_LIMIT_NOT_CHECKED: &str = "The active power plan's CPU performance limit (PROCTHROTTLEMAX) was not checked: powercfg did not report it.";

const GPU_TDR_PROVIDER: &str = "Display";
const GPU_TDR_EVENT_ID: u32 = 4101;
const GPU_TDR_DAYS: u64 = crash_timeline::SERIES_DAYS as u64;
const GPU_TDR_LIMIT: usize = 50;
const GPU_TDR_MIN_EVENTS: usize = 2;

const CPU_THROTTLE_PROVIDER: &str = "Microsoft-Windows-Kernel-Processor-Power";
const CPU_THROTTLE_EVENT_ID: u32 = 37;
const CPU_THROTTLE_DAYS: u64 = 14;
const CPU_THROTTLE_LIMIT: usize = 200;
const CPU_THROTTLE_MIN_EPISODES: usize = 3;
// One firmware cap logs per logical core within the same second; group them as one episode.
const CPU_THROTTLE_EPISODE_GAP_SECS: i64 = 60;
const PROCTHROTTLEMAX_GUID: &str = "bc5038f7-23e0-4960-96da-33abaf5935ec";

const HW_CATEGORY: &str = "Hardware & Stability";

fn minidump_dir() -> PathBuf {
    minidump_dir_in(crate::utils::cmd::windows_dir())
}
fn minidump_dir_in(windows: Option<&Path>) -> PathBuf {
    windows
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(windows_dir()))
        .join("Minidump")
}
fn windows_dir() -> String {
    windows_root().to_string_lossy().into_owned()
}
fn crash_filter() -> String {
    format!(
        "(Provider[@Name='{}' or @Name='{}' or @Name='{}']) and (EventID=1001 or EventID=41)",
        BUGCHECK_PROVIDERS[0], BUGCHECK_PROVIDERS[1], KERNEL_POWER_PROVIDER
    )
}
pub fn gpu_tdr_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{GPU_TDR_PROVIDER}'] and EventID={GPU_TDR_EVENT_ID}"),
        GPU_TDR_DAYS * 86_400_000,
        GPU_TDR_LIMIT,
    )
}
pub fn cpu_throttle_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{CPU_THROTTLE_PROVIDER}'] and EventID={CPU_THROTTLE_EVENT_ID}"),
        CPU_THROTTLE_DAYS * 86_400_000,
        CPU_THROTTLE_LIMIT,
    )
}
fn is_stale(modified: std::time::SystemTime) -> bool {
    modified
        .elapsed()
        .is_ok_and(|age| age > Duration::from_secs(DUMP_EVIDENCE_DAYS * 86_400))
}
fn fmt_local(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MinidumpInfo {
    pub bugcheck_code: u32,
    pub bugcheck_params: [u64; 4],
}

#[derive(Debug, Clone)]
struct CrashInstance {
    bugcheck_code: u32,
    when: Option<String>,
    logged: Option<DateTime<Utc>>,
    source_file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrashEventRecord {
    pub event_id: u32,
    pub bugcheck_code: Option<u32>,
    pub when: Option<String>,
    pub logged: Option<DateTime<Utc>>,
    pub dump_file: Option<String>,
    pub without_bugcheck: bool,
    pub raw_snippet: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BugcheckCategory {
    Memory,
    VideoDriver,
    Storage,
    System,
    Driver,
}

pub struct BugcheckInfo {
    pub code: u32,
    pub name: &'static str,
    pub summary: &'static str,
    pub category: BugcheckCategory,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StaleDumps {
    count: usize,
    bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
struct DumpCleanupResult {
    deleted: usize,
    left: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcThrottleMax {
    pub ac_percent: u32,
    pub dc_percent: u32,
}

pub struct CrashAnalysisModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    dump_dir: PathBuf,
    windows_dir: String,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
}

#[allow(clippy::too_many_arguments)]
fn stability_issue(
    id: &str,
    module_id: &str,
    title: impl Into<String>,
    severity: Severity,
    risk: RiskScore,
    description: impl Into<String>,
    details: impl Into<String>,
    recommended_fix: impl Into<String>,
    steps: &[&str],
) -> Issue {
    let issue = Issue::new(
        id,
        module_id,
        title,
        HW_CATEGORY,
        severity,
        risk,
        description,
        details,
        recommended_fix,
        steps.iter().map(|s| (*s).to_string()).collect(),
    );
    let phase = crate::engine::issue::RepairPhase::classify(&issue);
    let kind = crate::utils::usage_data::fix_kind(&issue.id);
    issue.with_repair_phase(phase).with_fix_kind(kind)
}

fn cmd_err(prefix: &str, out: &crate::utils::cmd::CmdOutput) -> String {
    format!(
        "{prefix} (exit code {:?}): {}",
        out.exit_code,
        out.error_detail()
    )
}

impl CrashAnalysisModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(registry)
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_runner_and_dump_dir(config, runner, minidump_dir())
    }

    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// Test seam reading minidumps from `dump_dir` instead of `<WindowsDir>\Minidump`.
    pub fn with_runner_and_dump_dir(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        dump_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            config,
            runner,
            registry: Arc::new(InMemoryRegistryStore::new()),
            dump_dir: dump_dir.into(),
            windows_dir: windows_dir(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }

    fn lookback_ms(&self) -> u64 {
        u64::from(self.config.max_event_log_hours.max(1)) * 3_600_000
    }

    /// Reads minidump headers on a blocking thread so large dumps never stall Tokio workers.
    async fn collect_dump_crashes(&self) -> (Vec<CrashInstance>, StaleDumps) {
        let dir = self.dump_dir.clone();
        tokio::task::spawn_blocking(move || {
            let (mut crashes, mut stale) = (Vec::new(), StaleDumps::default());
            for path in dump_dir_dmp_files(&dir) {
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if meta.modified().is_ok_and(is_stale) {
                    stale.count += 1;
                    stale.bytes += meta.len();
                    continue;
                }
                let Ok(bytes) = read_dump_header(&path) else {
                    continue;
                };
                let Some(info) = parse_minidump_header(&bytes) else {
                    continue;
                };
                let logged = meta.modified().ok().map(DateTime::<Utc>::from);
                crashes.push(CrashInstance {
                    bugcheck_code: info.bugcheck_code,
                    when: logged.map(fmt_local),
                    logged,
                    source_file: path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown.dmp")
                        .to_string(),
                });
            }
            (crashes, stale)
        })
        .await
        .unwrap_or_default()
    }

    async fn query_events(
        &self,
        dbg: &DebugTrace,
        query: &[String],
        timeout: Duration,
    ) -> Result<Vec<EventRecord>, String> {
        let args: Vec<&str> = query.iter().map(String::as_str).collect();
        read_events(dbg.run(&self.runner, "wevtutil.exe", &args, timeout).await)
    }

    async fn events(&self, dbg: &DebugTrace, query: Vec<String>) -> Option<Vec<EventRecord>> {
        match self
            .query_events(dbg, &query, Duration::from_secs(20))
            .await
        {
            Ok(events) => Some(events),
            Err(err) => {
                dbg.warn(format!("What-changed query failed: {err}")).await;
                None
            }
        }
    }

    async fn log_started_before(
        &self,
        dbg: &DebugTrace,
        query: [&str; 5],
        from: DateTime<Utc>,
    ) -> bool {
        self.events(dbg, query.map(str::to_string).to_vec())
            .await
            .and_then(|es| es.first().and_then(logged_at))
            .is_some_and(|start| start < from)
    }

    async fn restore_points(&self, dbg: &DebugTrace) -> Vec<RestorePoint> {
        let out = dbg
            .run_powershell(
                &self.runner,
                restore_point::LIST_SCRIPT,
                Duration::from_secs(30),
            )
            .await;
        match out {
            Ok(o) if o.success => restore_point::parse_restore_points(&o.stdout),
            Ok(o) => {
                dbg.warn(format!(
                    "Restore point list failed: exit code {:?}",
                    o.exit_code
                ))
                .await;
                Vec::new()
            }
            Err(err) => {
                dbg.warn(format!("Restore point list failed: {err}")).await;
                Vec::new()
            }
        }
    }

    async fn changes_before(
        &self,
        dbg: &DebugTrace,
        anchor: DateTime<Utc>,
    ) -> (Vec<Change>, Option<RestorePoint>) {
        let from = crash_timeline::week_before(anchor);
        let to = xpath_time(anchor);
        let week = format!(
            "TimeCreated[@SystemTime>='{}' and @SystemTime<='{to}']",
            xpath_time(from)
        );
        let until = format!("TimeCreated[@SystemTime<='{to}']");
        let mut changes = Vec::new();
        // Drivers and programs need a log older than the week to separate first installs from reinstalls.
        type ParseFn = fn(&[EventRecord]) -> Vec<Change>;
        type SourceSpec<'a> = (Option<[&'a str; 5]>, &'a str, String, usize, ParseFn);
        let sources: [SourceSpec<'_>; 3] = [
            (
                None,
                "System",
                format!("Provider[@Name='{WU_PROVIDER}'] and EventID=19 and {week}"),
                500,
                crash_timeline::updates,
            ),
            (
                Some(OLDEST_SYSTEM_EVENT),
                "System",
                format!("Provider[@Name='{SCM_PROVIDER}'] and EventID=7045 and {until}"),
                5000,
                crash_timeline::new_drivers,
            ),
            (
                Some(OLDEST_APPLICATION_EVENT),
                "Application",
                format!("Provider[@Name='{MSI_PROVIDER}'] and EventID=1033 and {until}"),
                5000,
                crash_timeline::new_programs,
            ),
        ];
        for (oldest, channel, filter, limit, parse) in sources {
            let ok = match oldest {
                Some(q) => self.log_started_before(dbg, q, from).await,
                None => true,
            };
            if ok && let Some(es) = self.events(dbg, event_query(channel, &filter, limit)).await {
                changes.extend(parse(&es));
            }
        }
        let changes = crash_timeline::before(anchor, changes);
        let point = crash_timeline::point_before(anchor, self.restore_points(dbg).await, &changes);
        (changes, point)
    }

    async fn what_changed(
        &self,
        dbg: &DebugTrace,
    ) -> Option<(DateTime<Utc>, Vec<Change>, Option<RestorePoint>)> {
        let series_ms = crash_timeline::SERIES_DAYS as u64 * 86_400_000;
        let first = crash_timeline::first_of_series(
            self.events(dbg, system_log_query(&crash_filter(), series_ms, 500))
                .await?
                .iter()
                .filter_map(logged_at)
                .collect(),
        )?;
        let (changes, point) = self.changes_before(dbg, first).await;
        (!changes.is_empty() || point.is_some()).then_some((first, changes, point))
    }

    async fn run_powercfg(
        &self,
        dbg: &DebugTrace,
        args: &[&str],
        label: &str,
    ) -> Result<String, String> {
        let out = dbg
            .run(&self.runner, "powercfg.exe", args, Duration::from_secs(10))
            .await
            .map_err(|err| format!("{label} could not be started: {err}"))?;
        if !out.success {
            return Err(cmd_err(label, &out));
        }
        Ok(out.stdout)
    }

    async fn query_proc_throttle_max(&self, dbg: &DebugTrace) -> Result<ProcThrottleMax, String> {
        let args = [
            "/query",
            "SCHEME_CURRENT",
            "SUB_PROCESSOR",
            "PROCTHROTTLEMAX",
        ];
        let stdout = self.run_powercfg(dbg, &args, "powercfg /query").await?;
        parse_proc_throttle_max(&stdout).ok_or_else(|| {
            "powercfg output did not contain AC/DC PROCTHROTTLEMAX values".to_string()
        })
    }

    // Excludes %LOCALAPPDATA%\CrashDumps because SystemCleanerModule owns user-mode dumps.
    fn delete_stale_dumps_script(&self) -> String {
        format!(
            "$ErrorActionPreference = 'Stop'; $dir = {0}; if (-not (Test-Path -LiteralPath $dir)) {{ [PSCustomObject]@{{ deleted = 0; left = 0 }}; return }}; $cut = (Get-Date).AddDays(-{DUMP_EVIDENCE_DAYS}); $deleted = 0; $left = 0; Get-ChildItem -LiteralPath $dir -Filter *.dmp -File -ErrorAction Stop | Where-Object {{ $_.LastWriteTime -lt $cut }} | ForEach-Object {{ try {{ Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $deleted++ }} catch {{ $left++ }} }}; [PSCustomObject]@{{ deleted = $deleted; left = $left }}",
            ps_single_quoted(&self.dump_dir.to_string_lossy())
        )
    }

    async fn scan_non_bsod_stability(&self, dbg: &DebugTrace, issues: &mut Vec<Issue>) {
        let (safe_reg, id, win) = (self.safe_registry(), self.id(), self.windows_dir.as_str());
        let shell = shell_extensions::findings(
            &*self.runner,
            &safe_reg,
            id,
            win,
            self.config.auto_backup_registry,
        )
        .await;
        self.record_subcheck(dbg, issues, shell, EXPLORER_NOT_CHECKED)
            .await;
        let apo = crate::modules::audio_health::apo_findings(&*self.runner, id, win).await;
        self.record_subcheck(
            dbg,
            issues,
            apo,
            crate::modules::audio_health::APO_NOT_CHECKED,
        )
        .await;
        issues.extend(self.scan_gpu_tdr_resets(dbg).await);
        issues.extend(self.scan_cpu_firmware_throttling(dbg).await);
        issues.extend(self.scan_cpu_ac_throttle_limit(dbg).await);
        let oom = crate::modules::oom_events::oom_findings(&*self.runner, id).await;
        self.record_subcheck(
            dbg,
            issues,
            oom,
            crate::modules::oom_events::OOM_NOT_CHECKED,
        )
        .await;
    }

    async fn record_subcheck(
        &self,
        dbg: &DebugTrace,
        issues: &mut Vec<Issue>,
        result: Result<Vec<Issue>, String>,
        note: &str,
    ) {
        match result {
            Ok(found) => issues.extend(found),
            Err(err) => {
                self.not_checked.push(note);
                dbg.warn(format!("{note}: {err}")).await;
            }
        }
    }

    async fn query_filtered_events(
        &self,
        dbg: &DebugTrace,
        query: &[String],
        provider: &str,
        event_id: u32,
        kv: &str,
        note: &str,
    ) -> Option<Vec<EventRecord>> {
        match self.query_events(dbg, query, Duration::from_secs(15)).await {
            Ok(events) => {
                let filtered: Vec<_> = events
                    .into_iter()
                    .filter(|e| e.provider == provider && e.event_id == event_id)
                    .collect();
                dbg.kv(kv, filtered.len().to_string()).await;
                Some(filtered)
            }
            Err(err) => {
                self.not_checked.push(note);
                dbg.warn(format!("{note}: {err}")).await;
                None
            }
        }
    }

    async fn scan_gpu_tdr_resets(&self, dbg: &DebugTrace) -> Option<Issue> {
        let tdr = self
            .query_filtered_events(
                dbg,
                &gpu_tdr_events_query(),
                GPU_TDR_PROVIDER,
                GPU_TDR_EVENT_ID,
                "gpu_tdr_4101_events",
                GPU_TDR_NOT_CHECKED,
            )
            .await?;
        if tdr.len() < GPU_TDR_MIN_EVENTS {
            return None;
        }
        let first = tdr.iter().filter_map(logged_at).min();
        let (changes, point) = match first {
            Some(ts) => self.changes_before(dbg, ts).await,
            None => (Vec::new(), None),
        };
        gpu_tdr_resets_finding(self.id(), &tdr, first, &changes, point.as_ref())
    }

    async fn scan_cpu_firmware_throttling(&self, dbg: &DebugTrace) -> Option<Issue> {
        let ev = self
            .query_filtered_events(
                dbg,
                &cpu_throttle_events_query(),
                CPU_THROTTLE_PROVIDER,
                CPU_THROTTLE_EVENT_ID,
                "cpu_firmware_throttle_events",
                CPU_THROTTLE_NOT_CHECKED,
            )
            .await?;
        cpu_firmware_throttling_finding(self.id(), &ev)
    }

    async fn scan_cpu_ac_throttle_limit(&self, dbg: &DebugTrace) -> Option<Issue> {
        match self.query_proc_throttle_max(dbg).await {
            Ok(limit) => {
                dbg.kv(
                    "procthrottlemax",
                    format!("AC={}%, DC={}%", limit.ac_percent, limit.dc_percent),
                )
                .await;
                cpu_ac_throttle_limit_finding(self.id(), limit)
            }
            Err(err) => {
                self.not_checked.push(CPU_POWER_LIMIT_NOT_CHECKED);
                dbg.warn(format!("PROCTHROTTLEMAX could not be read: {err}"))
                    .await;
                None
            }
        }
    }

    fn build_stale_dumps_issue(&self, stale: StaleDumps) -> Option<Issue> {
        (stale.count > STALE_DUMP_THRESHOLD).then(|| {
            let dir = self.dump_dir.display();
            Issue::new(
                "crash_stale_dumps",
                self.id(),
                format!("{} crash dump(s) older than {DUMP_EVIDENCE_DAYS} days", stale.count),
                "System Cleanup",
                Severity::Info,
                RiskScore::Low,
                format!("These crash dumps are older than {DUMP_EVIDENCE_DAYS} days and only take up space. Newer ones are kept: they are what the crash analysis reads."),
                format!("Older than {DUMP_EVIDENCE_DAYS} days in {dir}: {}", stale.count),
                format!("Delete crash dumps older than {DUMP_EVIDENCE_DAYS} days"),
                vec![format!("Delete the .dmp files older than {DUMP_EVIDENCE_DAYS} days in {dir}")],
            )
            .with_reclaimable_bytes(stale.bytes)
            .with_pace(RepairPace::Quick)
            .with_deletes_files(true)
            .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
            .with_fix_kind("crash_stale_dumps")
        })
    }

    fn build_video_tdr_issue(&self, video_crashes: &[&CrashInstance]) -> Issue {
        let count = video_crashes.len();
        stability_issue(
            "crash_video_tdr",
            self.id(),
            format!("GPU driver timeout / TDR crash(es) ({count} events)"),
            Severity::Critical,
            RiskScore::Medium,
            "Display driver / GPU stop codes indicate the graphics driver stopped responding or hit a power/thread fault. Typical causes are an unstable GPU driver, aggressive factory overclock, overheating or an undersized PSU under load spikes.",
            format!(
                "Stop code(s):\n{}\nCrashes: {count}\nDump files: {}",
                format_stop_codes(video_crashes, ": "),
                dump_files_summary(video_crashes),
            ),
            "Clean-reinstall the GPU driver and check GPU thermals",
            &[
                "Clean-reinstall the GPU driver (DDU, then latest stable vendor package)",
                "Check GPU temperatures under load and improve case airflow if needed",
                "If crashes persist, test with a known-stable driver branch or reduce core clock offsets",
            ],
        )
        .with_advice_only()
    }

    async fn build_memory_bugcheck_issue(&self, memory_crashes: &[&CrashInstance]) -> Issue {
        let count = memory_crashes.len();
        let memory_test = last_passed_memory_test(&*self.runner).await;
        memory_test_finding(
            stability_issue(
                "crash_memory_bugcheck",
                self.id(),
                format!("Memory-related BSOD stop code(s) ({count} crashes)"),
                Severity::Critical,
                RiskScore::Medium,
                "MEMORY_MANAGEMENT / PAGE_FAULT_IN_NONPAGED_AREA class stop codes point to defective or unstable RAM (XMP/EXPO timing instability, failing DIMM) or corrupted page tables.",
                format!(
                    "Stop code(s):\n{}\nCrashes: {count}\nDump files: {}",
                    format_stop_codes(memory_crashes, ": "),
                    dump_files_summary(memory_crashes),
                ),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and relax XMP/EXPO memory timings",
                &[
                    "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot",
                    "Lower XMP/EXPO memory frequency or increase DRAM voltage in BIOS",
                    "If errors persist, test DIMMs individually to isolate the failing module",
                ],
            ),
            memory_test,
            memory_crashes.iter().map(|c| c.logged),
        )
    }

    fn build_bugcheck_history_issue(&self, generic_crashes: &[&CrashInstance]) -> Issue {
        let count = generic_crashes.len();
        let severity = if count >= 3 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let title = match generic_crashes.first() {
            Some(c) if count == 1 => {
                format!("BSOD with stop code {}", stop_code_label(c.bugcheck_code))
            }
            _ => format!("Recurring BSOD history ({count} crashes)"),
        };
        let latest = generic_crashes
            .iter()
            .filter_map(|c| c.when.as_deref())
            .max()
            .unwrap_or("unknown");
        stability_issue(
            "crash_bugcheck_history",
            self.id(),
            title,
            severity,
            RiskScore::Low,
            "Windows stopped with a blue screen. A stop code says what kind of fault it was, not which driver caused it; a debugger can tell that from the dump.",
            format!(
                "Stop code distribution:\n{}\nMost recent: {latest}\nDump files: {}",
                format_stop_codes(generic_crashes, "\n  "),
                dump_files_summary(generic_crashes),
            ),
            "Find the module the crash happened in and review recent driver updates",
            &[
                "Open the dump in WinDbg and run !analyze -v: it names the module the crash happened in",
                "Review drivers updated shortly before the first crash and roll suspect updates back",
                "Run 'sfc /scannow' and 'DISM /Online /Cleanup-Image /RestoreHealth'",
            ],
        )
        .with_advice_only()
    }

    // BugcheckCode 0 is used directly instead of subtracting dumps, which could hide a power loss.
    fn build_unexpected_shutdown_issue(
        &self,
        unexpected_shutdowns: &[&CrashEventRecord],
        window_hours: u32,
    ) -> Issue {
        let count = unexpected_shutdowns.len();
        let times: Vec<&str> = unexpected_shutdowns
            .iter()
            .filter_map(|e| e.when.as_deref())
            .collect();
        let when = if times.is_empty() {
            "unknown".to_string()
        } else {
            times.join(", ")
        };
        stability_issue(
            "crash_unexpected_shutdown",
            self.id(),
            format!("{count} unexpected shutdown(s) without a bugcheck"),
            Severity::Warning,
            RiskScore::Low,
            "Kernel-Power event 41 was logged with bugcheck code 0: Windows went down without a clean shutdown and without a blue screen. The PC lost power, froze hard or was switched off at the power button; this points to PSU instability or overheating.",
            format!("Kernel-Power 41 with BugcheckCode 0 in the last {window_hours} h: {count}\nWhen: {when}"),
            "Check PSU capacity/cabling, CPU & GPU thermals and Windows reliability history",
            &[
                "Check CPU/GPU temperatures under load and clean dust from fans/radiators",
                "Verify the PSU is sized for peak system load and cables are fully seated",
                "Review Event Viewer reliability history around the shutdown timestamps",
            ],
        )
        .with_advice_only()
    }

    async fn fix_stale_dumps(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        if let Some(ref tx) = progress_tx {
            let _ = tx
                .send(FixProgress {
                    issue_id: issue_id.to_string(),
                    step_description: format!(
                        "Deleting crash dumps older than {DUMP_EVIDENCE_DAYS} days..."
                    ),
                    is_success: true,
                    error: None,
                    console_line: None,
                })
                .await;
        }
        // Use run_powershell + parse_ps_json instead of ps_json to avoid retrying a mutating script.
        let out = self
            .runner
            .run_powershell(
                &ps_json_script(&self.delete_stale_dumps_script()),
                Duration::from_secs(60),
            )
            .await?;
        if !out.success {
            return Err(cmd_err("The crash dumps could not be deleted", &out));
        }
        match parse_ps_json::<DumpCleanupResult>(&out.stdout) {
            Ok(DumpCleanupResult { deleted, left: 0 }) => Ok(format!(
                "{deleted} crash dump(s) older than {DUMP_EVIDENCE_DAYS} days deleted. Newer ones are kept."
            )),
            Ok(DumpCleanupResult { deleted, left }) => Err(format!(
                "{deleted} old crash dump(s) deleted, {left} could not be deleted."
            )),
            Err(err) => Err(format!(
                "The crash dumps could not be deleted (exit code {:?}): {err}",
                out.exit_code
            )),
        }
    }

    async fn fix_cpu_ac_throttle_limit(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        let dbg = DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging);
        dbg.section("raising active AC PROCTHROTTLEMAX to 100%")
            .await;
        let before = self.query_proc_throttle_max(&dbg).await.ok();
        let set_args = [
            "/setacvalueindex",
            "SCHEME_CURRENT",
            "SUB_PROCESSOR",
            "PROCTHROTTLEMAX",
            "100",
        ];
        self.run_powercfg(&dbg, &set_args, "powercfg /setacvalueindex")
            .await?;
        self.run_powercfg(
            &dbg,
            &["/setactive", "SCHEME_CURRENT"],
            "powercfg /setactive",
        )
        .await?;
        // Read-back verification ensures the active power plan actually applied 100%.
        match self.query_proc_throttle_max(&dbg).await {
            Ok(after) if after.ac_percent == 100 => Ok(match before {
                Some(prev) if prev.ac_percent < 100 => format!(
                    "Raised active AC maximum processor state from {}% to 100% (verified).",
                    prev.ac_percent
                ),
                _ => "Set active AC maximum processor state to 100% (verified).".to_string(),
            }),
            Ok(after) => Err(format!(
                "powercfg reported success, but active AC maximum processor state still reads back as {}% instead of 100%.",
                after.ac_percent
            )),
            Err(err) => Err(format!(
                "powercfg reported success, but the updated AC maximum processor state could not be verified: {err}"
            )),
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for CrashAnalysisModule {
    fn id(&self) -> &'static str {
        "crash_analysis"
    }
    fn name(&self) -> &'static str {
        "Crash Dump & BSOD Analyzer"
    }
    fn description(&self) -> &'static str {
        "Parses kernel minidumps, BugCheck events, GPU TDR resets, CPU throttling, low virtual memory (OOM) events, Audio APO crashes, and Explorer add-on crashes"
    }
    fn icon(&self) -> &'static str {
        "[DMP]"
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
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);
        let window_hours = self.config.max_event_log_hours.max(1);
        let step = async |pct, msg: &str, det: Option<&str>| {
            send_progress(&progress_tx, self.id(), pct, msg, det).await;
        };

        // Non-BSOD checks run before the crash-free early return.
        self.scan_non_bsod_stability(&dbg, &mut issues).await;
        let msg = format!(
            "Reading kernel minidumps from {}...",
            self.dump_dir.display()
        );
        step(15, &msg, Some("Parsing dump headers for stop codes...")).await;
        dbg.section("Minidump Directory").await;
        let (dump_crashes, stale) = self.collect_dump_crashes().await;
        for (k, v) in [
            ("dump_dir", self.dump_dir.display().to_string()),
            ("lookback_hours", window_hours.to_string()),
            ("recent_kernel_dumps", dump_crashes.len().to_string()),
            ("old_kernel_dumps", stale.count.to_string()),
        ] {
            dbg.kv(k, v).await;
        }
        if let Some(issue) = self.build_stale_dumps_issue(stale) {
            issues.push(issue);
        }

        step(
            50,
            "Correlating BugCheck (1001) & Kernel-Power (41) events...",
            Some("Querying System log via wevtutil..."),
        )
        .await;
        let query = system_log_query(&crash_filter(), self.lookback_ms(), 200);
        let events = match self
            .query_events(&dbg, &query, Duration::from_secs(15))
            .await
        {
            Ok(ev) => crash_events(ev),
            Err(err) => {
                dbg.warn(format!("Failed to query crash event logs: {err}"))
                    .await;
                return Err(err);
            }
        };
        let bc_ev: Vec<_> = events
            .iter()
            .filter(|e| e.event_id == 1001 && e.bugcheck_code.is_some())
            .collect();
        let kp_bc_ev: Vec<_> = events
            .iter()
            .filter(|e| e.event_id == 41 && e.bugcheck_code.is_some())
            .collect();
        let kp41 = events.iter().filter(|e| e.event_id == 41).count();
        let unexpected: Vec<_> = events.iter().filter(|e| e.without_bugcheck).collect();
        for (k, v) in [
            ("bugcheck_events", bc_ev.len()),
            ("kernel_power_41", kp41),
            ("kernel_power_41_without_bugcheck", unexpected.len()),
        ] {
            dbg.kv(k, v.to_string()).await;
        }

        let crashes = merge_crash_instances(dump_crashes, &bc_ev, &kp_bc_ev);
        if crashes.is_empty() && kp41 == 0 {
            step(
                100,
                "Crash analysis complete",
                Some("System is crash-free within the analysis window."),
            )
            .await;
            return Ok(issues);
        }

        step(
            80,
            "Classifying stop codes & crash frequency...",
            Some("Mapping bugcheck codes to root-cause categories..."),
        )
        .await;
        // Classify by stop code only; loaded driver lists in dumps do not identify the culprit.
        let (mut mem, mut vid, mut other) = (Vec::new(), Vec::new(), Vec::new());
        for crash in &crashes {
            match bugcheck_info(crash.bugcheck_code).map(|i| i.category) {
                Some(BugcheckCategory::VideoDriver) => vid.push(crash),
                Some(BugcheckCategory::Memory) => mem.push(crash),
                _ => other.push(crash),
            }
        }
        if !vid.is_empty() {
            issues.push(self.build_video_tdr_issue(&vid));
        }
        if !mem.is_empty() {
            issues.push(self.build_memory_bugcheck_issue(&mem).await);
        }
        if !other.is_empty() {
            issues.push(self.build_bugcheck_history_issue(&other));
        }
        if !unexpected.is_empty() {
            issues.push(self.build_unexpected_shutdown_issue(&unexpected, window_hours));
        }

        step(
            90,
            "Looking at what changed before the first crash...",
            None,
        )
        .await;
        if let Some((first, changes, point)) = self.what_changed(&dbg).await {
            issues.push(crash_timeline::finding(
                self.id(),
                first,
                &changes,
                point.as_ref(),
            ));
        }
        step(100, "Crash analysis complete", None).await;
        Ok(issues)
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            "crash_memory_bugcheck" => schedule_memory_test(&*self.runner).await,
            "crash_stale_dumps" => self.fix_stale_dumps(issue_id, progress_tx).await,
            "crash_cpu_ac_throttle_limit" => {
                self.fix_cpu_ac_throttle_limit(issue_id, progress_tx).await
            }
            id if id.starts_with(shell_extensions::ID_PREFIX) => {
                let safe_reg = self.safe_registry();
                shell_extensions::block(
                    &*self.runner,
                    &safe_reg,
                    id,
                    &self.windows_dir,
                    self.config
                        .auto_backup_registry
                        .then_some(self.backup_dir.as_path()),
                )
                .await
            }
            _ => Err(format!("Unknown crash analysis issue id: {issue_id}")),
        }
    }
}

fn merge_crash_instances(
    mut crashes: Vec<CrashInstance>,
    bugcheck_events: &[&CrashEventRecord],
    kp41_bugcheck_events: &[&CrashEventRecord],
) -> Vec<CrashInstance> {
    let dumps = crashes.len();
    for (events, source, check_all) in [
        (bugcheck_events, "Event 1001", false),
        (kp41_bugcheck_events, "Kernel-Power 41", true),
    ] {
        for e in events {
            let scope = if check_all {
                &crashes[..]
            } else {
                &crashes[..dumps]
            };
            if scope.iter().any(|existing| is_the_dump_of(existing, e)) {
                continue;
            }
            crashes.push(CrashInstance {
                bugcheck_code: e.bugcheck_code.unwrap_or(0),
                when: e.when.clone(),
                logged: e.logged,
                source_file: source.to_string(),
            });
        }
    }
    crashes
}

fn dump_files_summary(crashes: &[&CrashInstance]) -> String {
    crashes
        .iter()
        .map(|c| c.source_file.as_str())
        .take(4)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_stop_codes(crashes: &[&CrashInstance], summary_sep: &str) -> String {
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for c in crashes {
        *counts.entry(c.bugcheck_code).or_insert(0) += 1;
    }
    counts
        .iter()
        .map(|(&code, cnt)| match bugcheck_info(code) {
            Some(i) => format!("0x{code:08X} x{cnt} ({}){summary_sep}{}", i.name, i.summary),
            None => format!("0x{code:08X} x{cnt}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn stop_code_label(code: u32) -> String {
    match bugcheck_info(code) {
        Some(i) => format!("0x{code:08X} ({})", i.name),
        None => format!("0x{code:08X}"),
    }
}

fn dump_dir_dmp_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
        })
        .collect();
    files.sort();
    files
}

// Read only the header slice so multi-GB kernel dumps are never loaded into memory.
fn read_dump_header(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut header = Vec::new();
    std::fs::File::open(path)?
        .take(DUMP_HEADER_BYTES)
        .read_to_end(&mut header)?;
    Ok(header)
}

/// Parses `PAGEDUMP` (32-bit) or `PAGEDU64` (64-bit) kernel dump headers.
pub fn parse_minidump_header(bytes: &[u8]) -> Option<MinidumpInfo> {
    if bytes.len() < 8 || &bytes[0..4] != b"PAGE" {
        return None;
    }
    let (code_off, param_off, u64_params) = match &bytes[4..8] {
        b"DU64" => (0x38, 0x40, true),
        b"DUMP" => (0x28, 0x2C, false),
        _ => return None,
    };
    let read_le = |off: usize, len: usize| -> Option<u64> {
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(bytes.get(off..off + len)?);
        Some(u64::from_le_bytes(buf))
    };
    let mut info = MinidumpInfo {
        bugcheck_code: read_le(code_off, 4)? as u32,
        ..Default::default()
    };
    let width = if u64_params { 8 } else { 4 };
    for (i, slot) in info.bugcheck_params.iter_mut().enumerate() {
        *slot = read_le(param_off + i * width, width)?;
    }
    Some(info)
}

macro_rules! bugchecks {
    ($($code:expr => $name:expr, $sum:expr, $cat:ident;)*) => {
        &[$(($code, $name, $sum, BugcheckCategory::$cat)),*]
    };
}

const BUGCHECK_TABLE: &[(u32, &str, &str, BugcheckCategory)] = bugchecks! {
    0x03 => "INVALID_AFFINITY_SET", "Illegal processor affinity was requested", System;
    0x0A => "IRQL_NOT_LESS_OR_EQUAL", "A kernel-mode driver accessed paged memory at an invalid IRQL", Driver;
    0x18 => "REFERENCE_BY_POINTER", "Reference-counting inconsistency on a kernel object", System;
    0x19 => "BAD_POOL_HEADER", "Corrupted kernel pool header, often caused by a buggy driver or RAM", Memory;
    0x1A => "MEMORY_MANAGEMENT", "Severe memory management failure, typically defective RAM or corrupted page tables", Memory;
    0x1E => "KMODE_EXCEPTION_NOT_HANDLED", "An unhandled exception occurred in kernel mode", Driver;
    0x24 => "NTFS_FILE_SYSTEM", "NTFS volume corruption or a faulty storage stack", Storage;
    0x2E => "DATA_BUS_ERROR", "Parity error on the system bus, typically failing RAM or motherboard", Memory;
    0x3B => "SYSTEM_SERVICE_EXCEPTION", "An exception occurred while executing a system service", Driver;
    0x44 => "MULTIPLE_IRP_COMPLETE_REQUESTS", "A driver completed the same I/O request packet twice", Driver;
    0x50 => "PAGE_FAULT_IN_NONPAGED_AREA", "Invalid memory reference in non-paged RAM, classically a RAM or driver fault", Memory;
    0x77 => "KERNEL_STACK_INPAGE_ERROR", "A kernel stack page could not be read from disk, often a failing drive", Storage;
    0x7A => "KERNEL_DATA_INPAGE_ERROR", "Kernel data could not be paged in from disk - drive or controller fault", Storage;
    0x7F => "UNEXPECTED_KERNEL_MODE_TRAP", "CPU trap in kernel mode, often hardware (RAM/CPU) or overclock instability", Memory;
    0x9F => "DRIVER_POWER_STATE_FAILURE", "A driver stalled during a power transition (sleep/resume)", Driver;
    0xA0 => "INTERNAL_POWER_ERROR", "Power policy failure, commonly GPU power management on laptops", VideoDriver;
    0xC2 => "BAD_POOL_CALLER", "A driver made an invalid pool request, often RAM or driver corruption", Memory;
    0xC4 => "DRIVER_VERIFIER_DETECTED_VIOLATION", "Driver Verifier caught a driver breaking kernel rules", Driver;
    0xC5 => "DRIVER_CORRUPTED_EXPOOL", "A driver corrupted the executive pool", Driver;
    0xC9 => "DRIVER_VERIFIER_IOMANAGER_VIOLATION", "Driver Verifier caught an I/O manager violation", Driver;
    0xD1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "A driver accessed invalid memory at too high an IRQL", Driver;
    0xEA => "THREAD_STUCK_IN_DEVICE_DRIVER", "A display driver thread stopped responding, GPU/driver fault", VideoDriver;
    0xF5 => "FLTMGR_FILE_SYSTEM", "Filter Manager filesystem corruption", Storage;
    0xFC => "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "Code execution from non-executable memory, usually a buggy driver", Driver;
    0x109 => "CRITICAL_STRUCTURE_CORRUPTION", "Kernel code/data was modified, often by buggy drivers or malware", System;
    0x116 => "VIDEO_TDR_FAILURE", "The display driver failed to reset in time (Timeout Detection & Recovery)", VideoDriver;
    0x117 => "VIDEO_TDR_TIMEOUT_DETECTED", "The GPU stopped responding and the driver recovered or bugchecked", VideoDriver;
    0x124 => "WHEA_UNCORRECTABLE_ERROR", "Fatal hardware error reported by the CPU/platform (WHEA)", System;
    0x133 => "DPC_WATCHDOG_VIOLATION", "A deferred procedure call ran too long, typically storage/GPU drivers or SSD firmware", Driver;
    0x139 => "KERNEL_SECURITY_CHECK_FAILURE", "Kernel stack buffer overrun or security check failed, often driver or RAM related", System;
    0x13A => "KERNEL_MODE_HEAP_CORRUPTION", "Kernel heap corruption, commonly driver or RAM faults", Memory;
    0x154 => "UNEXPECTED_STORE_EXCEPTION", "Memory compression store error, frequently a failing SSD or RAM", Storage;
    0x15F => "CONNECTED_STANDBY_WATCHDOG_TIMEOUT", "Modern Standby watchdog expired during a sleep transition", Driver;
    0x1000007E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M", "A system thread raised an unhandled exception", Driver;
    0x100000D1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL_M", "DRIVER_IRQL_NOT_LESS_OR_EQUAL with modified parameters", Driver;
};

pub fn bugcheck_info(code: u32) -> Option<BugcheckInfo> {
    BUGCHECK_TABLE
        .iter()
        .find(|(c, ..)| *c == code)
        .map(|&(code, name, summary, category)| BugcheckInfo {
            code,
            name,
            summary,
            category,
        })
}

pub fn parse_crash_events(raw_output: &str) -> Vec<CrashEventRecord> {
    crash_events(parse_events(raw_output))
}

// Match MEMORY.DMP crashes by stop code and timestamp window because the minidump name differs.
fn is_the_dump_of(dump: &CrashInstance, event: &CrashEventRecord) -> bool {
    let named = event
        .dump_file
        .as_deref()
        .is_some_and(|name| dump.source_file.eq_ignore_ascii_case(name));
    let same_stop = event.bugcheck_code == Some(dump.bugcheck_code);
    let same_start = matches!(
        (dump.logged, event.logged),
        (Some(w), Some(l)) if (w - l).abs() <= chrono::TimeDelta::minutes(crash_timeline::SAME_CRASH_MINUTES)
    );
    named || (same_stop && same_start)
}

pub fn crash_events(events: Vec<EventRecord>) -> Vec<CrashEventRecord> {
    events
        .into_iter()
        .filter_map(|event| {
            let kp_code = event
                .data("BugcheckCode")
                .and_then(|c| c.trim().parse::<u32>().ok());
            // Missing or unreadable BugcheckCode must not be treated as 0.
            let without_bugcheck = event.provider == KERNEL_POWER_PROVIDER && kp_code == Some(0);
            let (bugcheck_code, dump_file) =
                if event.provider == KERNEL_POWER_PROVIDER && event.event_id == 41 {
                    (kp_code.filter(|&c| c != 0), None)
                } else if BUGCHECK_PROVIDERS.contains(&event.provider.as_str())
                    && event.event_id == 1001
                {
                    let code = event.data("param1").and_then(extract_hex_code);
                    let dump = event
                        .data("param2")
                        .and_then(|p| Path::new(p).file_name()?.to_str().map(str::to_string));
                    (code, dump)
                } else {
                    return None;
                };
            let logged = logged_at(&event);
            Some(CrashEventRecord {
                event_id: event.event_id,
                bugcheck_code,
                when: logged.map(fmt_local),
                logged,
                dump_file,
                without_bugcheck,
                raw_snippet: event.summary(),
            })
        })
        .collect()
}

fn extract_hex_code(line: &str) -> Option<u32> {
    let lower = line.trim().to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("0x") {
        let start = from + pos + 2;
        let hex: String = lower[start..]
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .take(8)
            .collect();
        if hex.len() == 8 {
            return u32::from_str_radix(&hex, 16).ok();
        }
        from = start;
    }
    None
}

pub fn gpu_tdr_resets_finding(
    module_id: &str,
    events: &[EventRecord],
    first_tdr: Option<DateTime<Utc>>,
    changes: &[Change],
    point: Option<&RestorePoint>,
) -> Option<Issue> {
    if events.len() < GPU_TDR_MIN_EVENTS {
        return None;
    }
    let count_label = if events.len() >= GPU_TDR_LIMIT {
        format!("{} or more", events.len())
    } else {
        events.len().to_string()
    };
    fn driver_of(e: &EventRecord) -> Option<&str> {
        e.data
            .first()
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
    }
    let mut drivers: Vec<&str> = Vec::new();
    for t in events.iter().filter_map(driver_of) {
        if !drivers.iter().any(|d| d.eq_ignore_ascii_case(t)) {
            drivers.push(t);
        }
    }
    let mut description = "Windows detected that the graphics driver stopped responding and recovered it without a blue screen (Display Event 4101, Timeout Detection and Recovery). This typically shows up as a brief black screen, freeze, or game/app crash caused by an unstable GPU driver, overclock, overheating, or unstable power delivery.".to_string();
    if !changes.is_empty() {
        description.push_str(&format!(
            " {} driver, update, or program change(s) were installed in the 7 days before the first reset; rolling back a recent driver or update is the quickest test.",
            changes.len()
        ));
    }
    let mut details = vec![format!(
        "Display Event 4101 count (last {GPU_TDR_DAYS} days): {count_label}"
    )];
    if !drivers.is_empty() {
        details.push(format!("Driver(s) reported: {}", drivers.join(", ")));
    }
    details.push("Recent events:".to_string());
    details.extend(events.iter().take(6).map(|e| {
        format!("  {}  {}", e.summary(), driver_of(e).unwrap_or(""))
            .trim_end()
            .to_string()
    }));
    let mut steps = vec![
        "Clean-reinstall the GPU driver (DDU in Safe Mode, then the latest stable vendor package)"
            .to_string(),
        "Check GPU temperatures under load, case airflow, and PCIe power cables".to_string(),
    ];
    if !changes.is_empty() || point.is_some() {
        let header = match first_tdr {
            Some(first) => format!(
                "Changes in the 7 days before the first TDR reset ({}):",
                first.with_timezone(&Local).format("%d %b %Y, %H:%M")
            ),
            None => "Changes in the 7 days before the first TDR reset:".to_string(),
        };
        details.push(header);
        if let Some(rp) = point {
            let when = rp.time_in(&Local);
            details.push(format!(
                "  Restore point before it: {when}  {}",
                rp.description
            ));
            steps.push(format!(
                "Consider System Restore (rstrui.exe) to {when}, \"{}\"",
                rp.description
            ));
        }
        details.extend(changes.iter().map(|c| format!("  {}", c.line())));
        let mut kinds: Vec<_> = changes.iter().map(|c| c.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        steps.extend(kinds.into_iter().map(|k| k.undo().to_string()));
    }
    let rec = if changes.is_empty() {
        "Clean-reinstall the GPU driver and check GPU temperatures and power delivery"
    } else {
        "Review the recent driver/update changes before the resets, clean-reinstall the GPU driver, and check GPU thermals"
    };
    Some(
        Issue::new(
            "crash_gpu_tdr_resets",
            module_id,
            format!("GPU driver reset without a BSOD ({count_label} times in the last {GPU_TDR_DAYS} days)"),
            HW_CATEGORY,
            Severity::Warning,
            RiskScore::Low,
            description,
            details.join("\n"),
            rec,
            steps,
        )
        .with_advice_only()
        .with_repair_phase(crate::engine::issue::RepairPhase::RebootAndRemaining)
        .with_fix_kind("crash_gpu_tdr_resets"),
    )
}

/// Clusters Event 37 entries within `CPU_THROTTLE_EPISODE_GAP_SECS` into single episodes.
pub fn cpu_throttle_episode_times(events: &[EventRecord]) -> Vec<Option<DateTime<Utc>>> {
    let mut timed: Vec<_> = events.iter().filter_map(logged_at).collect();
    timed.sort_unstable();
    let mut episodes: Vec<Option<DateTime<Utc>>> = Vec::new();
    for ts in timed {
        let same = episodes.last().and_then(|l| *l).is_some_and(|prev| {
            ts - prev <= chrono::TimeDelta::seconds(CPU_THROTTLE_EPISODE_GAP_SECS)
        });
        if !same {
            episodes.push(Some(ts));
        }
    }
    episodes.extend(std::iter::repeat_n(
        None,
        events.iter().filter(|e| logged_at(e).is_none()).count(),
    ));
    episodes
}

pub fn cpu_firmware_throttling_finding(module_id: &str, events: &[EventRecord]) -> Option<Issue> {
    let episodes = cpu_throttle_episode_times(events);
    if episodes.len() < CPU_THROTTLE_MIN_EPISODES {
        return None;
    }
    let ep = episodes.len();
    let total = if events.len() >= CPU_THROTTLE_LIMIT {
        format!("{} or more", events.len())
    } else {
        events.len().to_string()
    };
    let mut details = vec![
        format!(
            "Kernel-Processor-Power Event 37 episodes (last {CPU_THROTTLE_DAYS} days): {ep} ({total} per-core log entries)"
        ),
        "Recent throttling episodes:".to_string(),
    ];
    details.extend(episodes.iter().rev().take(6).map(|ts| {
        format!(
            "  {}",
            ts.map(fmt_local)
                .unwrap_or_else(|| "unknown time".to_string())
        )
    }));
    Some(
        stability_issue(
            "crash_cpu_firmware_throttling",
            module_id,
            format!("CPU speed was repeatedly limited by firmware ({ep} episodes in the last {CPU_THROTTLE_DAYS} days)"),
            Severity::Warning,
            RiskScore::Low,
            "Windows logged recurring Kernel-Processor-Power Event 37 warnings: system firmware capped processor speed due to high temperatures, power-adapter or PSU limits, or BIOS power management. Reinstalling Windows will not solve firmware or thermal throttling; inspect cooling, dust, power delivery, and BIOS/UEFI firmware first.",
            details.join("\n"),
            "Check CPU cooling, fans/dust, power adapter or PSU, and BIOS/UEFI firmware updates",
            &[
                "Monitor CPU temperatures under load and clean dust from fans, heatsinks, and vents",
                "Check the laptop charger wattage and connector, or verify desktop PSU and motherboard VRM cooling",
                "Update BIOS/UEFI and chipset firmware from the system or motherboard vendor",
                "Inspect cooler mounting and thermal paste if temperatures remain high",
            ],
        )
        .with_advice_only(),
    )
}

fn parse_powercfg_hex_line(line: &str) -> Option<u32> {
    let token = line.rsplit_once(':')?.1.trim();
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    ((1..=8).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u32::from_str_radix(digits, 16).ok())?
}

/// Language-independent parser for `powercfg /query ... PROCTHROTTLEMAX`.
/// Requires a non-hex metadata line before AC/DC so truncated output or `UNKNOWN` fails safe.
pub fn parse_proc_throttle_max(output: &str) -> Option<ProcThrottleMax> {
    let lower = output.to_ascii_lowercase();
    let anchor = lower
        .find(PROCTHROTTLEMAX_GUID)
        .or_else(|| lower.find("procthrottlemax"))?;
    let lines: Vec<_> = output[anchor..]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 3 || parse_powercfg_hex_line(lines[lines.len() - 3]).is_some() {
        return None;
    }
    let ac_percent = parse_powercfg_hex_line(lines[lines.len() - 2])?;
    let dc_percent = parse_powercfg_hex_line(lines[lines.len() - 1])?;
    (ac_percent <= 100 && dc_percent <= 100).then_some(ProcThrottleMax {
        ac_percent,
        dc_percent,
    })
}

pub fn cpu_ac_throttle_limit_finding(module_id: &str, limit: ProcThrottleMax) -> Option<Issue> {
    if limit.ac_percent >= 100 {
        return None;
    }
    let (ac, dc) = (limit.ac_percent, limit.dc_percent);
    // Starts unselected because some laptop users intentionally cap AC CPU state for noise/thermals.
    let mut issue = stability_issue(
        "crash_cpu_ac_throttle_limit",
        module_id,
        format!("Active AC power plan limits maximum CPU state to {ac}%"),
        Severity::Warning,
        RiskScore::Medium,
        format!("The active Windows power plan caps maximum processor state (PROCTHROTTLEMAX) on AC power to {ac}% instead of 100%, which reduces CPU speed and disables turbo boost while plugged in. This repair starts unticked because some laptop users set a lower cap intentionally to reduce temperatures or fan noise."),
        format!("Setting: SUB_PROCESSOR / PROCTHROTTLEMAX ({PROCTHROTTLEMAX_GUID})\nCurrent AC limit: {ac}% (0x{ac:08X})\nCurrent DC (battery) limit: {dc}% (0x{dc:08X})\nExpected AC limit: 100% (0x00000064)"),
        format!("Raise the active AC power plan's maximum processor state from {ac}% back to 100%"),
        &[
            "Run 'powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100'",
            "Activate the updated plan with 'powercfg /setactive SCHEME_CURRENT'",
            "Verify that the AC maximum processor state reads back as 100%",
        ],
    )
    .with_pace(RepairPace::Quick);
    issue.is_selected = false;
    Some(issue)
}

#[cfg(test)]
#[path = "crash_analysis_tests.rs"]
mod tests;
