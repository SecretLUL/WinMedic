use crate::engine::issue::{Issue, RepairPace, RiskScore, Severity};
use crate::modules::crash_timeline::{self, Change};
use crate::modules::event_log::{
    last_passed_memory_test, memory_test_finding, schedule_memory_test,
};
use crate::modules::shell_extensions;
use crate::modules::{DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_progress};
use crate::safety::reg_backup::RegBackupManager;
use crate::safety::restore_point::{self, RestorePoint};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner, ps_single_quoted, windows_root};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{
    EventRecord, MSI_PROVIDER, SCM_PROVIDER, WU_PROVIDER, event_query, logged_at, parse_events,
    read_events, system_log_query, xpath_time,
};
use crate::utils::registry::{RegistryStore, SafeRegistry, WindowsRegistryStore};
use chrono::{DateTime, Local, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Where Windows writes its minidumps: `Minidump` in the Windows folder, as
/// Windows reports that folder. It was `C:\Windows\Minidump` whatever drive
/// Windows is on: elsewhere no dump was read, crashes older than the event
/// window were invisible and old dumps were never offered for cleanup
/// (#278).
fn minidump_dir() -> PathBuf {
    minidump_dir_in(crate::utils::cmd::windows_dir())
}

fn minidump_dir_in(windows: Option<&Path>) -> PathBuf {
    windows
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(windows_dir()))
        .join("Minidump")
}

/// Above this many old dump files the triage suggests cleaning up.
const STALE_DUMP_THRESHOLD: usize = 5;
/// Dumps younger than this are the crash analysis' evidence and are kept;
/// older ones only take up space. Deleting the evidence made the crash
/// findings disappear, and the blue screens looked repaired.
const DUMP_EVIDENCE_DAYS: u64 = crash_timeline::SERIES_DAYS as u64;

/// Parsed kernel minidump header information.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MinidumpInfo {
    pub bugcheck_code: u32,
    pub bugcheck_params: [u64; 4],
}

/// A crash instance reconstructed from a dump file or a BugCheck event.
#[derive(Debug, Clone)]
struct CrashInstance {
    bugcheck_code: u32,
    when: Option<String>,
    /// When it happened, to compare with a memory test.
    logged: Option<DateTime<Utc>>,
    source_file: String,
}

/// Parsed System-log crash event (BugCheck 1001 / Kernel-Power 41).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrashEventRecord {
    pub event_id: u32,
    pub bugcheck_code: Option<u32>,
    /// When it was logged, local time, `%Y-%m-%d %H:%M` like the dump times.
    pub when: Option<String>,
    /// When it was logged.
    pub logged: Option<DateTime<Utc>>,
    /// The file name of the dump a bugcheck event points at, so the same
    /// crash is not counted once from the dump and again from the event.
    pub dump_file: Option<String>,
    /// Kernel-Power 41 with `BugcheckCode` 0: Windows went down without a
    /// bugcheck.
    pub without_bugcheck: bool,
    pub raw_snippet: String,
}

const KERNEL_POWER_PROVIDER: &str = "Microsoft-Windows-Kernel-Power";

/// Who logs Event 1001 for a bugcheck. Current Windows logs it as
/// WER-SystemErrorReporting; the event source that Event Viewer shows, and
/// older systems used as the provider, is "BugCheck". A query for "BugCheck"
/// alone returns nothing on Windows 10/11, so the event half of the crash
/// correlation never saw a single bugcheck there.
const BUGCHECK_PROVIDERS: [&str; 2] = ["Microsoft-Windows-WER-SystemErrorReporting", "BugCheck"];

/// Bugchecks (1001) and unexpected shutdowns (Kernel-Power 41).
fn crash_filter() -> String {
    format!(
        "(Provider[@Name='{}' or @Name='{}' or @Name='{}']) and (EventID=1001 or EventID=41)",
        BUGCHECK_PROVIDERS[0], BUGCHECK_PROVIDERS[1], KERNEL_POWER_PROVIDER,
    )
}

fn windows_dir() -> String {
    windows_root().to_string_lossy().into_owned()
}

/// The oldest event in the System log: how far back it reaches.
const OLDEST_SYSTEM_EVENT: [&str; 5] = ["qe", "System", "/c:1", "/rd:false", "/f:xml"];
/// The oldest event in the Application log: how far back it reaches.
const OLDEST_APPLICATION_EVENT: [&str; 5] = ["qe", "Application", "/c:1", "/rd:false", "/f:xml"];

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

pub struct CrashAnalysisModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    dump_dir: PathBuf,
    /// `%SystemRoot%`: a module Explorer crashed in inside it is Windows' own.
    windows_dir: String,
    /// Where registry backups go.
    backup_dir: PathBuf,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

// What the window says after a scan that gave a part of this check up
// (#338). Until then it was a line of the verbose trace only.
const EXPLORER_NOT_CHECKED: &str =
    "Explorer's crashes were not checked: the event log could not be read.";
const GPU_TDR_NOT_CHECKED: &str =
    "GPU driver resets (Display Event 4101) were not checked: the event log could not be read.";
const CPU_THROTTLE_NOT_CHECKED: &str =
    "Firmware/thermal CPU throttling (Event 37) was not checked: the event log could not be read.";
const CPU_POWER_LIMIT_NOT_CHECKED: &str = "The active power plan's CPU performance limit (PROCTHROTTLEMAX) was not checked: powercfg did not report it.";

// Hardware & Stability placement note:
// GPU TDR resets without BSOD (Display Event 4101) and CPU throttling checks
// (Kernel-Processor-Power Event 37 + active AC power plan PROCTHROTTLEMAX) are
// placed in CrashAnalysisModule because all of them diagnose hardware/driver
// and thermal/power instability under the "Hardware & Stability" category,
// sharing the same event-log XML and 7-day change-timeline infrastructure
// without requiring a separate module registration in `src/modules/mod.rs`.

const GPU_TDR_PROVIDER: &str = "Display";
const GPU_TDR_EVENT_ID: u32 = 4101;
const GPU_TDR_DAYS: u64 = crash_timeline::SERIES_DAYS as u64;
const GPU_TDR_LIMIT: usize = 50;
/// Minimum Display Event 4101 count in 30 days to report recurring GPU resets
/// (a single isolated reset after a driver install is ignored).
const GPU_TDR_MIN_EVENTS: usize = 2;

const CPU_THROTTLE_PROVIDER: &str = "Microsoft-Windows-Kernel-Processor-Power";
const CPU_THROTTLE_EVENT_ID: u32 = 37;
const CPU_THROTTLE_DAYS: u64 = 14;
const CPU_THROTTLE_LIMIT: usize = 200;
/// Minimum distinct throttling episodes in 14 days to filter out one-time boot
/// or plug/unplug artifacts.
const CPU_THROTTLE_MIN_EPISODES: usize = 3;
/// Event 37 records logged within this window across multiple logical cores
/// belong to one throttling episode.
const CPU_THROTTLE_EPISODE_GAP_SECS: i64 = 60;

/// Invariant power setting GUID for `PROCTHROTTLEMAX` (Maximum processor state).
const PROCTHROTTLEMAX_GUID: &str = "bc5038f7-23e0-4960-96da-33abaf5935ec";

/// System log query for Display Event 4101 (GPU driver TDR reset without BSOD)
/// over the last [`GPU_TDR_DAYS`] days, newest first.
pub fn gpu_tdr_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{GPU_TDR_PROVIDER}'] and EventID={GPU_TDR_EVENT_ID}"),
        GPU_TDR_DAYS * 86_400_000,
        GPU_TDR_LIMIT,
    )
}

/// System log query for Kernel-Processor-Power Event 37 (firmware/thermal CPU
/// speed cap) over the last [`CPU_THROTTLE_DAYS`] days, newest first.
pub fn cpu_throttle_events_query() -> Vec<String> {
    system_log_query(
        &format!("Provider[@Name='{CPU_THROTTLE_PROVIDER}'] and EventID={CPU_THROTTLE_EVENT_ID}"),
        CPU_THROTTLE_DAYS * 86_400_000,
        CPU_THROTTLE_LIMIT,
    )
}

/// Dump files older than [`DUMP_EVIDENCE_DAYS`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StaleDumps {
    count: usize,
    bytes: u64,
}

/// Whether a file last written at `modified` is older than the evidence
/// window.
fn is_stale(modified: std::time::SystemTime) -> bool {
    modified
        .elapsed()
        .is_ok_and(|age| age > Duration::from_secs(DUMP_EVIDENCE_DAYS * 86_400))
}

impl CrashAnalysisModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let registry: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(registry)
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            config,
            runner,
            registry,
            dump_dir: minidump_dir(),
            windows_dir: windows_dir(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    /// Inject a [`RegistryStore`] (live Win32 adapter or in-memory test adapter).
    pub fn with_registry(mut self, registry: Arc<dyn RegistryStore>) -> Self {
        self.registry = registry;
        self
    }

    fn safe_registry(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }

    /// For tests: keep registry backups here.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// Test seam: like [`Self::with_runner`] but reading dumps from a custom
    /// directory so tests never touch the real `C:\Windows\Minidump`.
    pub fn with_runner_and_dump_dir(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        dump_dir: impl Into<PathBuf>,
    ) -> Self {
        let registry: Arc<dyn RegistryStore> =
            Arc::new(WindowsRegistryStore::via_runner(runner.clone()));
        Self {
            config,
            runner,
            registry,
            dump_dir: dump_dir.into(),
            windows_dir: windows_dir(),
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
        }
    }

    fn lookback_ms(&self) -> u64 {
        u64::from(self.config.max_event_log_hours.max(1)) * 3_600_000
    }

    /// Reads the `*.dmp` files in `dump_dir` younger than
    /// [`DUMP_EVIDENCE_DAYS`] as crash instances, and counts the older ones.
    ///
    /// The files are read on a blocking thread. A kernel dump can be hundreds of
    /// megabytes; read on the async task, the read would hold a Tokio worker,
    /// and a cancelled scan would wait for it to finish.
    ///
    /// No admin rights or no crashes at all is not an error: the event-log
    /// correlation still works.
    async fn collect_dump_crashes(&self) -> (Vec<CrashInstance>, StaleDumps) {
        let dir = self.dump_dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut crashes = Vec::new();
            let mut stale = StaleDumps::default();

            for path in dump_dir_dmp_files(&dir) {
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if meta.modified().is_ok_and(is_stale) {
                    stale.count += 1;
                    stale.bytes += meta.len();
                    continue;
                }
                let logged = meta.modified().ok().map(DateTime::<Utc>::from);
                let modified =
                    logged.map(|t| t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string());
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown.dmp")
                    .to_string();

                let Ok(bytes) = read_dump_header(&path) else {
                    continue;
                };
                let Some(info) = parse_minidump_header(&bytes) else {
                    continue;
                };

                crashes.push(CrashInstance {
                    bugcheck_code: info.bugcheck_code,
                    when: modified,
                    logged,
                    source_file: file_name,
                });
            }

            (crashes, stale)
        })
        .await
        .unwrap_or_default()
    }

    /// Run `wevtutil.exe` and parse the resulting XML events.
    async fn query_events(
        &self,
        dbg: &DebugTrace,
        query: &[String],
        timeout: Duration,
    ) -> Result<Vec<EventRecord>, String> {
        let args: Vec<&str> = query.iter().map(String::as_str).collect();
        read_events(dbg.run(&self.runner, "wevtutil.exe", &args, timeout).await)
    }

    /// The events a `wevtutil` query returns, or `None` when it failed.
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

    /// Windows' restore points; none when the list could not be read, which
    /// takes Administrator.
    async fn restore_points(&self, dbg: &DebugTrace) -> Vec<RestorePoint> {
        let out = dbg
            .run_powershell(
                &self.runner,
                restore_point::LIST_SCRIPT,
                Duration::from_secs(30),
            )
            .await;
        match out {
            Ok(out) if out.success => restore_point::parse_restore_points(&out.stdout),
            Ok(out) => {
                dbg.warn(format!(
                    "Restore point list failed: exit code {:?}",
                    out.exit_code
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

    /// What changed in the 7 days before `anchor` (updates, new kernel drivers,
    /// new programs) and the newest restore point from before `anchor`.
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
        let updates = format!("Provider[@Name='{WU_PROVIDER}'] and EventID=19 and {week}");
        if let Some(events) = self.events(dbg, event_query("System", &updates, 500)).await {
            changes.extend(crash_timeline::updates(&events));
        }
        // A driver is new at its first install, which only a log that began
        // before the week can tell.
        let log_start = self
            .events(dbg, OLDEST_SYSTEM_EVENT.map(str::to_string).to_vec())
            .await
            .and_then(|events| events.first().and_then(logged_at));
        let services = format!("Provider[@Name='{SCM_PROVIDER}'] and EventID=7045 and {until}");
        if log_start.is_some_and(|start| start < from)
            && let Some(events) = self
                .events(dbg, event_query("System", &services, 5000))
                .await
        {
            changes.extend(crash_timeline::new_drivers(&events));
        }
        // Similarly, only an Application log that began before the week can
        // tell a first program install from a repair/reinstall.
        let app_log_start = self
            .events(dbg, OLDEST_APPLICATION_EVENT.map(str::to_string).to_vec())
            .await
            .and_then(|events| events.first().and_then(logged_at));
        let programs = format!("Provider[@Name='{MSI_PROVIDER}'] and EventID=1033 and {until}");
        if app_log_start.is_some_and(|start| start < from)
            && let Some(events) = self
                .events(dbg, event_query("Application", &programs, 5000))
                .await
        {
            changes.extend(crash_timeline::new_programs(&events));
        }

        let changes = crash_timeline::before(anchor, changes);
        let point = crash_timeline::point_before(anchor, self.restore_points(dbg).await, &changes);
        (changes, point)
    }

    /// The first crash of the last [`crash_timeline::SERIES_DAYS`] days, what
    /// changed in the week before it and the restore point from before it;
    /// `None` when the logs show no change and there is no such point.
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

    /// Reads the active power scheme's `PROCTHROTTLEMAX` AC and DC percentages.
    async fn query_proc_throttle_max(&self, dbg: &DebugTrace) -> Result<ProcThrottleMax, String> {
        let out = dbg
            .run(
                &self.runner,
                "powercfg.exe",
                &[
                    "/query",
                    "SCHEME_CURRENT",
                    "SUB_PROCESSOR",
                    "PROCTHROTTLEMAX",
                ],
                Duration::from_secs(10),
            )
            .await?;
        if !out.success {
            return Err(format!(
                "powercfg /query failed (exit code {:?}): {}",
                out.exit_code,
                out.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        parse_proc_throttle_max(&out.stdout).ok_or_else(|| {
            "powercfg output did not contain AC/DC PROCTHROTTLEMAX values".to_string()
        })
    }

    /// Deletes the kernel minidumps older than [`DUMP_EVIDENCE_DAYS`] and
    /// prints `deleted|left`.
    ///
    /// Only those: they are what this module reads. It also counted and
    /// deleted the old dumps in `%LOCALAPPDATA%\CrashDumps`, programs' dumps,
    /// which it never reads and which the cleaner's "error reports & crash
    /// dumps" finding empties. Both findings start ticked, so the same files
    /// were promised twice in "Frees about", and this one said "Newer ones
    /// are kept" about a folder the cleaner emptied in the same run.
    fn delete_stale_dumps_script(&self) -> String {
        format!(
            "$ErrorActionPreference = 'Stop'; $dir = {0}; if (-not (Test-Path -LiteralPath $dir)) {{ '0|0'; exit 0 }}; $cut = (Get-Date).AddDays(-{DUMP_EVIDENCE_DAYS}); $deleted = 0; $left = 0; Get-ChildItem -LiteralPath $dir -Filter *.dmp -File -ErrorAction Stop | Where-Object {{ $_.LastWriteTime -lt $cut }} | ForEach-Object {{ try {{ Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $deleted++ }} catch {{ $left++ }} }}; '{{0}}|{{1}}' -f $deleted, $left",
            ps_single_quoted(&self.dump_dir.to_string_lossy())
        )
    }

    /// Non-BSOD stability checks: these happen without a blue screen, so they
    /// run before the early return for crash-free systems.
    async fn scan_non_bsod_stability(&self, dbg: &DebugTrace, issues: &mut Vec<Issue>) {
        // Explorer crashing in a program's add-on
        let safe_reg = self.safe_registry();
        match shell_extensions::findings(
            &*self.runner,
            &safe_reg,
            self.id(),
            &self.windows_dir,
            self.config.auto_backup_registry,
        )
        .await
        {
            Ok(found) => issues.extend(found),
            Err(err) => {
                self.not_checked.push(EXPLORER_NOT_CHECKED);
                dbg.warn(format!("Explorer's crashes were not checked: {err}"))
                    .await
            }
        }

        // Windows Audio Device Graph Isolation (audiodg.exe) crashing in a
        // third-party Audio Processing Object (APO)
        match crate::modules::audio_health::apo_findings(
            &*self.runner,
            self.id(),
            &self.windows_dir,
        )
        .await
        {
            Ok(found) => issues.extend(found),
            Err(err) => {
                self.not_checked
                    .push(crate::modules::audio_health::APO_NOT_CHECKED);
                dbg.warn(format!("Audio APO crashes were not checked: {err}"))
                    .await
            }
        }

        // A. Recurring GPU TDR resets without BSOD (Display Event 4101)
        if let Some(issue) = self.scan_gpu_tdr_resets(dbg).await {
            issues.push(issue);
        }

        // B. Firmware / thermal CPU throttling (Kernel-Processor-Power Event 37)
        if let Some(issue) = self.scan_cpu_firmware_throttling(dbg).await {
            issues.push(issue);
        }

        // C. Active AC power plan PROCTHROTTLEMAX < 100%
        if let Some(issue) = self.scan_cpu_ac_throttle_limit(dbg).await {
            issues.push(issue);
        }

        // D. Low virtual memory / out-of-commit events (Resource-Exhaustion-Detector Event 2004)
        match crate::modules::oom_events::oom_findings(&*self.runner, self.id()).await {
            Ok(found) => issues.extend(found),
            Err(err) => {
                self.not_checked
                    .push(crate::modules::oom_events::OOM_NOT_CHECKED);
                dbg.warn(format!(
                    "Low virtual memory events (Event 2004) could not be read: {err}"
                ))
                .await;
            }
        }
    }

    async fn scan_gpu_tdr_resets(&self, dbg: &DebugTrace) -> Option<Issue> {
        let tdr_query = gpu_tdr_events_query();
        match self
            .query_events(dbg, &tdr_query, Duration::from_secs(15))
            .await
        {
            Ok(events) => {
                let tdr_events: Vec<EventRecord> = events
                    .into_iter()
                    .filter(|e| e.provider == GPU_TDR_PROVIDER && e.event_id == GPU_TDR_EVENT_ID)
                    .collect();
                dbg.kv("gpu_tdr_4101_events", tdr_events.len().to_string())
                    .await;
                if tdr_events.len() < GPU_TDR_MIN_EVENTS {
                    return None;
                }
                let first_tdr = tdr_events.iter().filter_map(logged_at).min();
                let (changes, point) = match first_tdr {
                    Some(first) => self.changes_before(dbg, first).await,
                    None => (Vec::new(), None),
                };
                gpu_tdr_resets_finding(self.id(), &tdr_events, first_tdr, &changes, point.as_ref())
            }
            Err(err) => {
                self.not_checked.push(GPU_TDR_NOT_CHECKED);
                dbg.warn(format!("GPU TDR events (4101) could not be read: {err}"))
                    .await;
                None
            }
        }
    }

    async fn scan_cpu_firmware_throttling(&self, dbg: &DebugTrace) -> Option<Issue> {
        let throttle_query = cpu_throttle_events_query();
        match self
            .query_events(dbg, &throttle_query, Duration::from_secs(15))
            .await
        {
            Ok(events) => {
                let throttle_events: Vec<EventRecord> = events
                    .into_iter()
                    .filter(|e| {
                        e.provider == CPU_THROTTLE_PROVIDER && e.event_id == CPU_THROTTLE_EVENT_ID
                    })
                    .collect();
                dbg.kv(
                    "cpu_firmware_throttle_events",
                    throttle_events.len().to_string(),
                )
                .await;
                cpu_firmware_throttling_finding(self.id(), &throttle_events)
            }
            Err(err) => {
                self.not_checked.push(CPU_THROTTLE_NOT_CHECKED);
                dbg.warn(format!(
                    "CPU firmware throttling events (37) could not be read: {err}"
                ))
                .await;
                None
            }
        }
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

    /// Dumps nobody needs any more, whether or not anything crashed lately.
    fn build_stale_dumps_issue(&self, stale: StaleDumps) -> Option<Issue> {
        if stale.count <= STALE_DUMP_THRESHOLD {
            return None;
        }
        Some(
            Issue::new(
                "crash_stale_dumps",
                self.id(),
                format!(
                    "{} crash dump(s) older than {DUMP_EVIDENCE_DAYS} days",
                    stale.count
                ),
                "System Cleanup",
                Severity::Info,
                RiskScore::Low,
                format!("These crash dumps are older than {DUMP_EVIDENCE_DAYS} days and only take up space. Newer ones are kept: they are what the crash analysis reads."),
                format!(
                    "Older than {DUMP_EVIDENCE_DAYS} days in {}: {}",
                    self.dump_dir.display(),
                    stale.count
                ),
                format!("Delete crash dumps older than {DUMP_EVIDENCE_DAYS} days"),
                vec![format!(
                    "Delete the .dmp files older than {DUMP_EVIDENCE_DAYS} days in {}",
                    self.dump_dir.display()
                )],
            )
            .with_reclaimable_bytes(stale.bytes)
            .with_pace(RepairPace::Quick)
            .with_deletes_files(true),
        )
    }

    /// 1. GPU / TDR crashes.
    fn build_video_tdr_issue(&self, video_crashes: &[&CrashInstance]) -> Issue {
        let count = video_crashes.len();
        let stop_lines = format_stop_codes(video_crashes);
        Issue::new(
            "crash_video_tdr",
            self.id(),
            format!("GPU driver timeout / TDR crash(es) ({} events)", count),
            "Hardware & Stability",
            Severity::Critical,
            RiskScore::Medium,
            "Display driver / GPU stop codes indicate the graphics driver stopped responding or hit a power/thread fault. Typical causes are an unstable GPU driver, aggressive factory overclock, overheating or an undersized PSU under load spikes.",
            format!(
                "Stop code(s):\n{}\nCrashes: {}\nDump files: {}",
                stop_lines,
                count,
                dump_files_summary(video_crashes),
            ),
            "Clean-reinstall the GPU driver and check GPU thermals",
            vec![
                "Clean-reinstall the GPU driver (DDU, then latest stable vendor package)"
                    .to_string(),
                "Check GPU temperatures under load and improve case airflow if needed".to_string(),
                "If crashes persist, test with a known-stable driver branch or reduce core clock offsets"
                    .to_string(),
            ],
        )
        .with_advice_only()
    }

    /// 2. Memory-class stop codes.
    async fn build_memory_bugcheck_issue(&self, memory_crashes: &[&CrashInstance]) -> Issue {
        let count = memory_crashes.len();
        let stop_lines = format_stop_codes(memory_crashes);
        let memory_test = last_passed_memory_test(&*self.runner).await;
        memory_test_finding(
            Issue::new(
                "crash_memory_bugcheck",
                self.id(),
                format!("Memory-related BSOD stop code(s) ({} crashes)", count),
                "Hardware & Stability",
                Severity::Critical,
                RiskScore::Medium,
                "MEMORY_MANAGEMENT / PAGE_FAULT_IN_NONPAGED_AREA class stop codes point to defective or unstable RAM (XMP/EXPO timing instability, failing DIMM) or corrupted page tables.",
                format!(
                    "Stop code(s):\n{}\nCrashes: {}\nDump files: {}",
                    stop_lines,
                    count,
                    dump_files_summary(memory_crashes),
                ),
                "Schedule Windows Memory Diagnostic (mdsched.exe) and relax XMP/EXPO memory timings",
                vec![
                    "Schedule Windows Memory Diagnostic (mdsched.exe) for the next reboot"
                        .to_string(),
                    "Lower XMP/EXPO memory frequency or increase DRAM voltage in BIOS".to_string(),
                    "If errors persist, test DIMMs individually to isolate the failing module"
                        .to_string(),
                ],
            ),
            memory_test,
            memory_crashes.iter().map(|c| c.logged),
        )
    }

    /// 3. Every other stop code.
    fn build_bugcheck_history_issue(&self, generic_crashes: &[&CrashInstance]) -> Issue {
        let count = generic_crashes.len();
        let severity = if count >= 3 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        let mut code_counts: BTreeMap<u32, usize> = BTreeMap::new();
        for crash in generic_crashes {
            *code_counts.entry(crash.bugcheck_code).or_insert(0) += 1;
        }
        let details = code_counts
            .iter()
            .map(|(&code, cnt)| match bugcheck_info(code) {
                Some(i) => format!("0x{code:08X} x{cnt} ({})\n  {}", i.name, i.summary),
                None => format!("0x{code:08X} x{cnt}"),
            })
            .collect::<Vec<_>>()
            .join("\n");
        // One crash is no history.
        let title = match code_counts.keys().next() {
            Some(&code) if count == 1 => {
                format!("BSOD with stop code {}", stop_code_label(code))
            }
            _ => format!("Recurring BSOD history ({count} crashes)"),
        };

        Issue::new(
            "crash_bugcheck_history",
            self.id(),
            title,
            "Hardware & Stability",
            severity,
            RiskScore::Low,
            "Windows stopped with a blue screen. A stop code says what kind of fault it was, not which driver caused it; a debugger can tell that from the dump.",
            format!(
                "Stop code distribution:\n{}\nMost recent: {}\nDump files: {}",
                details,
                generic_crashes
                    .iter()
                    .filter_map(|c| c.when.as_deref())
                    .max()
                    .unwrap_or("unknown"),
                dump_files_summary(generic_crashes),
            ),
            "Find the module the crash happened in and review recent driver updates",
            vec![
                "Open the dump in WinDbg and run !analyze -v: it names the module the crash happened in"
                    .to_string(),
                "Review drivers updated shortly before the first crash and roll suspect updates back"
                    .to_string(),
                "Run 'sfc /scannow' and 'DISM /Online /Cleanup-Image /RestoreHealth'".to_string(),
            ],
        )
        .with_advice_only()
    }

    /// 4. Kernel-Power 41 events that say there was no bugcheck. A bugcheck
    /// puts its stop code into the event, 0 means none. Subtracting the dumps
    /// instead let a blue screen days ago, outside the event window, "explain"
    /// a power loss today.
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
        Issue::new(
            "crash_unexpected_shutdown",
            self.id(),
            format!("{count} unexpected shutdown(s) without a bugcheck"),
            "Hardware & Stability",
            Severity::Warning,
            RiskScore::Low,
            "Kernel-Power event 41 was logged with bugcheck code 0: Windows went down without a clean shutdown and without a blue screen. The PC lost power, froze hard or was switched off at the power button; this points to PSU instability or overheating.",
            format!(
                "Kernel-Power 41 with BugcheckCode 0 in the last {window_hours} h: {count}\nWhen: {}",
                if times.is_empty() {
                    "unknown".to_string()
                } else {
                    times.join(", ")
                }
            ),
            "Check PSU capacity/cabling, CPU & GPU thermals and Windows reliability history",
            vec![
                "Check CPU/GPU temperatures under load and clean dust from fans/radiators"
                    .to_string(),
                "Verify the PSU is sized for peak system load and cables are fully seated"
                    .to_string(),
                "Review Event Viewer reliability history around the shutdown timestamps".to_string(),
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
        let out = self
            .runner
            .run_powershell(&self.delete_stale_dumps_script(), Duration::from_secs(60))
            .await?;
        if !out.success {
            return Err(format!(
                "The crash dumps could not be deleted (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        match deleted_and_left(&out.stdout) {
            Some((deleted, 0)) => Ok(format!(
                "{deleted} crash dump(s) older than {DUMP_EVIDENCE_DAYS} days deleted. Newer ones are kept."
            )),
            Some((deleted, left)) => Err(format!(
                "{deleted} old crash dump(s) deleted, {left} could not be deleted."
            )),
            None => Err(format!(
                "The crash dumps could not be deleted (exit code {:?}): {}",
                out.exit_code,
                out.stderr.trim()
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
        let set_out = dbg
            .run(
                &self.runner,
                "powercfg.exe",
                &[
                    "/setacvalueindex",
                    "SCHEME_CURRENT",
                    "SUB_PROCESSOR",
                    "PROCTHROTTLEMAX",
                    "100",
                ],
                Duration::from_secs(10),
            )
            .await
            .map_err(|err| format!("powercfg could not be started: {err}"))?;
        if !set_out.success {
            let detail = if set_out.stderr.trim().is_empty() {
                set_out.stdout.trim()
            } else {
                set_out.stderr.trim()
            };
            return Err(format!(
                "powercfg /setacvalueindex failed (exit code {:?}): {}",
                set_out.exit_code, detail
            ));
        }
        let active_out = dbg
            .run(
                &self.runner,
                "powercfg.exe",
                &["/setactive", "SCHEME_CURRENT"],
                Duration::from_secs(10),
            )
            .await
            .map_err(|err| format!("powercfg /setactive could not be started: {err}"))?;
        if !active_out.success {
            let detail = if active_out.stderr.trim().is_empty() {
                active_out.stdout.trim()
            } else {
                active_out.stderr.trim()
            };
            return Err(format!(
                "powercfg /setactive failed (exit code {:?}): {}",
                active_out.exit_code, detail
            ));
        }
        // Mandatory read-back verification: a repaired finding must stay repaired.
        match self.query_proc_throttle_max(&dbg).await {
            Ok(after) if after.ac_percent == 100 => match before {
                Some(prev) if prev.ac_percent < 100 => Ok(format!(
                    "Raised active AC maximum processor state from {}% to 100% (verified).",
                    prev.ac_percent
                )),
                _ => Ok("Set active AC maximum processor state to 100% (verified).".to_string()),
            },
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

        self.scan_non_bsod_stability(&dbg, &mut issues).await;

        // Step 1: read minidump files
        send_progress(
            &progress_tx,
            self.id(),
            15,
            &format!(
                "Reading kernel minidumps from {}...",
                self.dump_dir.display()
            ),
            Some("Parsing dump headers for stop codes..."),
        )
        .await;

        dbg.section("Minidump Directory").await;
        dbg.kv("dump_dir", self.dump_dir.display().to_string())
            .await;
        dbg.kv("lookback_hours", window_hours.to_string()).await;

        let (dump_crashes, stale) = self.collect_dump_crashes().await;
        dbg.kv("recent_kernel_dumps", dump_crashes.len().to_string())
            .await;
        dbg.kv("old_kernel_dumps", stale.count.to_string()).await;

        if let Some(issue) = self.build_stale_dumps_issue(stale) {
            issues.push(issue);
        }

        // Step 2: correlate System event log (BugCheck 1001, Kernel-Power 41)
        send_progress(
            &progress_tx,
            self.id(),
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
            Ok(events) => crash_events(events),
            Err(err) => {
                dbg.warn(format!("Failed to query crash event logs: {}", err))
                    .await;
                return Err(err);
            }
        };
        let bugcheck_events: Vec<&CrashEventRecord> = events
            .iter()
            .filter(|e| e.event_id == 1001 && e.bugcheck_code.is_some())
            .collect();
        let kp41_bugcheck_events: Vec<&CrashEventRecord> = events
            .iter()
            .filter(|e| e.event_id == 41 && e.bugcheck_code.is_some())
            .collect();
        let kernel_power_41: usize = events.iter().filter(|e| e.event_id == 41).count();
        let unexpected_shutdowns: Vec<&CrashEventRecord> =
            events.iter().filter(|e| e.without_bugcheck).collect();
        dbg.kv("bugcheck_events", bugcheck_events.len().to_string())
            .await;
        dbg.kv("kernel_power_41", kernel_power_41.to_string()).await;
        dbg.kv(
            "kernel_power_41_without_bugcheck",
            unexpected_shutdowns.len().to_string(),
        )
        .await;

        let crashes = merge_crash_instances(dump_crashes, &bugcheck_events, &kp41_bugcheck_events);

        if crashes.is_empty() && kernel_power_41 == 0 {
            send_progress(
                &progress_tx,
                self.id(),
                90,
                "No BSOD or unexpected-shutdown records found",
                Some("System is crash-free within the analysis window."),
            )
            .await;
            send_progress(
                &progress_tx,
                self.id(),
                100,
                "Crash analysis complete",
                None,
            )
            .await;
            return Ok(issues);
        }

        // Step 3: classify crashes
        send_progress(
            &progress_tx,
            self.id(),
            80,
            "Classifying stop codes & crash frequency...",
            Some("Mapping bugcheck codes to root-cause categories..."),
        )
        .await;

        // Crashes are told apart by their stop code alone, classified through
        // `bugcheck_info`. A minidump lists every driver that was loaded, so a
        // driver name found in it says nothing about which one crashed.
        let mut memory_crashes = Vec::new();
        let mut video_crashes = Vec::new();
        let mut generic_crashes = Vec::new();

        for crash in &crashes {
            match bugcheck_info(crash.bugcheck_code).map(|i| i.category) {
                Some(BugcheckCategory::VideoDriver) => video_crashes.push(crash),
                Some(BugcheckCategory::Memory) => memory_crashes.push(crash),
                _ => generic_crashes.push(crash),
            }
        }

        if !video_crashes.is_empty() {
            issues.push(self.build_video_tdr_issue(&video_crashes));
        }
        if !memory_crashes.is_empty() {
            issues.push(self.build_memory_bugcheck_issue(&memory_crashes).await);
        }
        if !generic_crashes.is_empty() {
            issues.push(self.build_bugcheck_history_issue(&generic_crashes));
        }
        if !unexpected_shutdowns.is_empty() {
            issues.push(self.build_unexpected_shutdown_issue(&unexpected_shutdowns, window_hours));
        }

        // 5. What changed before the crashes began
        send_progress(
            &progress_tx,
            self.id(),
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

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Crash analysis complete",
            None,
        )
        .await;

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
            // The video, unexpected-shutdown and bugcheck-history findings
            // are advice: a repair run never asks. Opening Device Manager
            // and calling that a repair counted them as fixed.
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
            _ => Err(format!("Unknown crash analysis issue id: {}", issue_id)),
        }
    }
}

/// Merge dump + Event 1001 + non-zero Kernel-Power 41 crash instances.
///
/// A bugcheck usually leaves a dump, an Event 1001, and a KP 41; all three
/// within `SAME_CRASH_MINUTES` with the same stop code are one crash.
fn merge_crash_instances(
    mut crashes: Vec<CrashInstance>,
    bugcheck_events: &[&CrashEventRecord],
    kp41_bugcheck_events: &[&CrashEventRecord],
) -> Vec<CrashInstance> {
    let dumps = crashes.len();
    for e in bugcheck_events {
        if crashes[..dumps].iter().any(|dump| is_the_dump_of(dump, e)) {
            continue;
        }
        crashes.push(CrashInstance {
            bugcheck_code: e.bugcheck_code.unwrap_or(0),
            when: e.when.clone(),
            logged: e.logged,
            source_file: "Event 1001".to_string(),
        });
    }
    for e in kp41_bugcheck_events {
        if crashes.iter().any(|existing| is_the_dump_of(existing, e)) {
            continue;
        }
        crashes.push(CrashInstance {
            bugcheck_code: e.bugcheck_code.unwrap_or(0),
            when: e.when.clone(),
            logged: e.logged,
            source_file: "Kernel-Power 41".to_string(),
        });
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

/// Format deduplicated stop codes with their [`BugcheckInfo`] name and summary.
fn format_stop_codes(crashes: &[&CrashInstance]) -> String {
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for crash in crashes {
        *counts.entry(crash.bugcheck_code).or_insert(0) += 1;
    }
    counts
        .iter()
        .map(|(&code, cnt)| match bugcheck_info(code) {
            Some(i) => format!("0x{code:08X} x{cnt} ({}): {}", i.name, i.summary),
            None => format!("0x{code:08X} x{cnt}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `0x0000009F (DRIVER_POWER_STATE_FAILURE)`, or the bare code when
/// [`bugcheck_info`] does not know it.
fn stop_code_label(code: u32) -> String {
    match bugcheck_info(code) {
        Some(info) => format!("0x{code:08X} ({})", info.name),
        None => format!("0x{code:08X}"),
    }
}

/// The `deleted|left` line the stale-dump cleanup prints.
fn deleted_and_left(stdout: &str) -> Option<(usize, usize)> {
    let (deleted, left) = stdout
        .lines()
        .rev()
        .find_map(|line| line.trim().split_once('|'))?;
    Some((deleted.parse().ok()?, left.parse().ok()?))
}

fn dump_dir_dmp_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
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

/// How much of a dump is read. [`parse_minidump_header`] looks at its first
/// 96 bytes.
const DUMP_HEADER_BYTES: u64 = 4096;

/// The start of the dump at `path`, which holds its header.
///
/// Every dump of the last 30 days was read whole for it (#282): a minidump
/// is a few megabytes, and a kernel dump copied into the folder far more.
fn read_dump_header(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut header = Vec::new();
    std::fs::File::open(path)?
        .take(DUMP_HEADER_BYTES)
        .read_to_end(&mut header)?;
    Ok(header)
}

/// Parses the kernel dump header (`PAGEDUMP` / `PAGEDU64` signatures) to
/// extract the bugcheck code and its four parameters.
///
/// Header layout (documented `DUMP_HEADER` / `DUMP_HEADER64`):
/// 32-bit: signature `PAGE`+`DUMP`, BugCheckCode at 0x28, params (u32) at 0x2C.
/// 64-bit: signature `PAGE`+`DU64`, BugCheckCode at 0x38, params (u64) at 0x40.
pub fn parse_minidump_header(bytes: &[u8]) -> Option<MinidumpInfo> {
    if bytes.len() < 8 || &bytes[0..4] != b"PAGE" {
        return None;
    }

    let mut info = MinidumpInfo::default();
    let (code_off, param_off, param_u64): (usize, usize, bool) = match &bytes[4..8] {
        b"DU64" => (0x38, 0x40, true),
        b"DUMP" => (0x28, 0x2C, false),
        _ => return None,
    };

    let read_le = |off: usize, len: usize| -> Option<u64> {
        if off + len > bytes.len() {
            return None;
        }
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(&bytes[off..off + len]);
        Some(u64::from_le_bytes(buf))
    };

    info.bugcheck_code = read_le(code_off, 4)? as u32;
    for (i, slot) in info.bugcheck_params.iter_mut().enumerate() {
        *slot = if param_u64 {
            read_le(param_off + i * 8, 8)?
        } else {
            read_le(param_off + i * 4, 4)?
        };
    }

    Some(info)
}

/// Human-readable information for the most common bugcheck codes.
pub fn bugcheck_info(code: u32) -> Option<BugcheckInfo> {
    let info = match code {
        0x03 => (
            "INVALID_AFFINITY_SET",
            "Illegal processor affinity was requested",
            BugcheckCategory::System,
        ),
        0x0A => (
            "IRQL_NOT_LESS_OR_EQUAL",
            "A kernel-mode driver accessed paged memory at an invalid IRQL",
            BugcheckCategory::Driver,
        ),
        0x1A => (
            "MEMORY_MANAGEMENT",
            "Severe memory management failure, typically defective RAM or corrupted page tables",
            BugcheckCategory::Memory,
        ),
        0x18 => (
            "REFERENCE_BY_POINTER",
            "Reference-counting inconsistency on a kernel object",
            BugcheckCategory::System,
        ),
        0x19 => (
            "BAD_POOL_HEADER",
            "Corrupted kernel pool header, often caused by a buggy driver or RAM",
            BugcheckCategory::Memory,
        ),
        0x1E => (
            "KMODE_EXCEPTION_NOT_HANDLED",
            "An unhandled exception occurred in kernel mode",
            BugcheckCategory::Driver,
        ),
        0x24 => (
            "NTFS_FILE_SYSTEM",
            "NTFS volume corruption or a faulty storage stack",
            BugcheckCategory::Storage,
        ),
        0x2E => (
            "DATA_BUS_ERROR",
            "Parity error on the system bus, typically failing RAM or motherboard",
            BugcheckCategory::Memory,
        ),
        0x3B => (
            "SYSTEM_SERVICE_EXCEPTION",
            "An exception occurred while executing a system service",
            BugcheckCategory::Driver,
        ),
        0x44 => (
            "MULTIPLE_IRP_COMPLETE_REQUESTS",
            "A driver completed the same I/O request packet twice",
            BugcheckCategory::Driver,
        ),
        0x50 => (
            "PAGE_FAULT_IN_NONPAGED_AREA",
            "Invalid memory reference in non-paged RAM, classically a RAM or driver fault",
            BugcheckCategory::Memory,
        ),
        0x77 => (
            "KERNEL_STACK_INPAGE_ERROR",
            "A kernel stack page could not be read from disk, often a failing drive",
            BugcheckCategory::Storage,
        ),
        0x7A => (
            "KERNEL_DATA_INPAGE_ERROR",
            "Kernel data could not be paged in from disk - drive or controller fault",
            BugcheckCategory::Storage,
        ),
        0x7F => (
            "UNEXPECTED_KERNEL_MODE_TRAP",
            "CPU trap in kernel mode, often hardware (RAM/CPU) or overclock instability",
            BugcheckCategory::Memory,
        ),
        0x9F => (
            "DRIVER_POWER_STATE_FAILURE",
            "A driver stalled during a power transition (sleep/resume)",
            BugcheckCategory::Driver,
        ),
        0xA0 => (
            "INTERNAL_POWER_ERROR",
            "Power policy failure, commonly GPU power management on laptops",
            BugcheckCategory::VideoDriver,
        ),
        0xC2 => (
            "BAD_POOL_CALLER",
            "A driver made an invalid pool request, often RAM or driver corruption",
            BugcheckCategory::Memory,
        ),
        0xC4 => (
            "DRIVER_VERIFIER_DETECTED_VIOLATION",
            "Driver Verifier caught a driver breaking kernel rules",
            BugcheckCategory::Driver,
        ),
        0xC5 => (
            "DRIVER_CORRUPTED_EXPOOL",
            "A driver corrupted the executive pool",
            BugcheckCategory::Driver,
        ),
        0xC9 => (
            "DRIVER_VERIFIER_IOMANAGER_VIOLATION",
            "Driver Verifier caught an I/O manager violation",
            BugcheckCategory::Driver,
        ),
        0xD1 => (
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
            "A driver accessed invalid memory at too high an IRQL",
            BugcheckCategory::Driver,
        ),
        0xEA => (
            "THREAD_STUCK_IN_DEVICE_DRIVER",
            "A display driver thread stopped responding, GPU/driver fault",
            BugcheckCategory::VideoDriver,
        ),
        0xF5 => (
            "FLTMGR_FILE_SYSTEM",
            "Filter Manager filesystem corruption",
            BugcheckCategory::Storage,
        ),
        0xFC => (
            "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
            "Code execution from non-executable memory, usually a buggy driver",
            BugcheckCategory::Driver,
        ),
        0x109 => (
            "CRITICAL_STRUCTURE_CORRUPTION",
            "Kernel code/data was modified, often by buggy drivers or malware",
            BugcheckCategory::System,
        ),
        0x116 => (
            "VIDEO_TDR_FAILURE",
            "The display driver failed to reset in time (Timeout Detection & Recovery)",
            BugcheckCategory::VideoDriver,
        ),
        0x117 => (
            "VIDEO_TDR_TIMEOUT_DETECTED",
            "The GPU stopped responding and the driver recovered or bugchecked",
            BugcheckCategory::VideoDriver,
        ),
        0x124 => (
            "WHEA_UNCORRECTABLE_ERROR",
            "Fatal hardware error reported by the CPU/platform (WHEA)",
            BugcheckCategory::System,
        ),
        0x133 => (
            "DPC_WATCHDOG_VIOLATION",
            "A deferred procedure call ran too long, typically storage/GPU drivers or SSD firmware",
            BugcheckCategory::Driver,
        ),
        0x139 => (
            "KERNEL_SECURITY_CHECK_FAILURE",
            "Kernel stack buffer overrun or security check failed, often driver or RAM related",
            BugcheckCategory::System,
        ),
        0x13A => (
            "KERNEL_MODE_HEAP_CORRUPTION",
            "Kernel heap corruption, commonly driver or RAM faults",
            BugcheckCategory::Memory,
        ),
        0x154 => (
            "UNEXPECTED_STORE_EXCEPTION",
            "Memory compression store error, frequently a failing SSD or RAM",
            BugcheckCategory::Storage,
        ),
        0x15F => (
            "CONNECTED_STANDBY_WATCHDOG_TIMEOUT",
            "Modern Standby watchdog expired during a sleep transition",
            BugcheckCategory::Driver,
        ),
        0x1000007E => (
            "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M",
            "A system thread raised an unhandled exception",
            BugcheckCategory::Driver,
        ),
        0x100000D1 => (
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL_M",
            "DRIVER_IRQL_NOT_LESS_OR_EQUAL with modified parameters",
            BugcheckCategory::Driver,
        ),
        _ => return None,
    };
    Some(BugcheckInfo {
        code,
        name: info.0,
        summary: info.1,
        category: info.2,
    })
}

/// Parses `wevtutil /f:xml` System-log output into crash event records
/// (bugcheck Event 1001 with its stop code, Kernel-Power Event 41).
pub fn parse_crash_events(raw_output: &str) -> Vec<CrashEventRecord> {
    crash_events(parse_events(raw_output))
}

/// Whether `dump`, a minidump, was written for the crash `event` reports.
///
/// The event names the dump Windows wrote. With "Automatic memory dump",
/// Windows' default, that is `C:\Windows\MEMORY.DMP`, and the minidump of the
/// same crash lies next to it under another name: by the name alone the two
/// were two crashes, "Recurring BSOD history (2 crashes)" after one blue
/// screen. So a minidump with the event's stop code, written within
/// [`crash_timeline::SAME_CRASH_MINUTES`] of the event, is that crash too.
/// Windows writes both at the start after the crash.
fn is_the_dump_of(dump: &CrashInstance, event: &CrashEventRecord) -> bool {
    let named = event
        .dump_file
        .as_deref()
        .is_some_and(|name| dump.source_file.eq_ignore_ascii_case(name));
    let same_stop = event.bugcheck_code == Some(dump.bugcheck_code);
    let same_start = matches!(
        (dump.logged, event.logged),
        (Some(written), Some(logged))
            if (written - logged).abs()
                <= chrono::TimeDelta::minutes(crash_timeline::SAME_CRASH_MINUTES)
    );
    named || (same_stop && same_start)
}

/// The bugcheck and Kernel-Power 41 events among `events`.
pub fn crash_events(events: Vec<EventRecord>) -> Vec<CrashEventRecord> {
    events
        .into_iter()
        .filter_map(|event| {
            // Down without a bugcheck: Kernel-Power 41 with BugcheckCode 0.
            // A missing or unreadable code is not taken for 0.
            let without_bugcheck = event.provider == KERNEL_POWER_PROVIDER
                && event
                    .data("BugcheckCode")
                    .and_then(|code| code.trim().parse::<u32>().ok())
                    == Some(0);
            let (bugcheck_code, dump_file) = if event.provider == KERNEL_POWER_PROVIDER {
                // Kernel-Power also logs events other than 41.
                if event.event_id != 41 {
                    return None;
                }
                // Decimal, and 0 when the machine went down without one.
                let code = event
                    .data("BugcheckCode")
                    .and_then(|code| code.trim().parse::<u32>().ok())
                    .filter(|&code| code != 0);
                (code, None)
            } else if BUGCHECK_PROVIDERS.contains(&event.provider.as_str()) {
                if event.event_id != 1001 {
                    return None;
                }
                // param1: "0x0000009f (0x..., 0x..., 0x..., 0x...)",
                // param2: the dump Windows wrote for it.
                let code = event.data("param1").and_then(extract_hex_code);
                let dump = event.data("param2").and_then(|path| {
                    Path::new(path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(str::to_string)
                });
                (code, dump)
            } else {
                return None;
            };
            let logged = logged_at(&event);
            let when = logged.map(|t| t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string());
            Some(CrashEventRecord {
                event_id: event.event_id,
                bugcheck_code,
                when,
                logged,
                dump_file,
                without_bugcheck,
                raw_snippet: event.summary(),
            })
        })
        .collect()
}

/// Extracts the first `0x........` (8 hex digits) stop code on a line.
fn extract_hex_code(line: &str) -> Option<u32> {
    let line = line.trim();
    let lower = line.to_lowercase();
    let mut search_from = 0usize;
    while let Some(pos) = lower[search_from..].find("0x") {
        let start = search_from + pos + 2;
        let hex: String = lower[start..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .take(8)
            .collect();
        if hex.len() == 8 {
            return u32::from_str_radix(&hex, 16).ok();
        }
        search_from = start;
        if search_from >= lower.len() {
            break;
        }
    }
    None
}

/// Advice-only finding for recurring GPU driver Timeout Detection and Recovery
/// (TDR) resets without a BSOD (`Display` Event 4101), optionally correlated
/// with changes from the 7 days before the first reset.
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

    // Display Event 4101 puts the driver module name (e.g. `nvlddmkm`,
    // `amdwddmg`, `igfx`) in the first `<Data>` element.
    let mut drivers: Vec<String> = Vec::new();
    for event in events {
        if let Some((_, value)) = event.data.first() {
            let trimmed = value.trim();
            if !trimmed.is_empty() && !drivers.iter().any(|d| d.eq_ignore_ascii_case(trimmed)) {
                drivers.push(trimmed.to_string());
            }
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
    for event in events.iter().take(6) {
        let driver = event
            .data
            .first()
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .unwrap_or("");
        details.push(
            format!("  {}  {driver}", event.summary())
                .trim_end()
                .to_string(),
        );
    }

    let mut steps = vec![
        "Clean-reinstall the GPU driver (DDU in Safe Mode, then the latest stable vendor package)"
            .to_string(),
        "Check GPU temperatures under load, case airflow, and PCIe power cables".to_string(),
    ];
    if !changes.is_empty() || point.is_some() {
        if let Some(first) = first_tdr {
            let first_local = first.with_timezone(&Local).format("%d %b %Y, %H:%M");
            details.push(format!(
                "Changes in the 7 days before the first TDR reset ({first_local}):"
            ));
        } else {
            details.push("Changes in the 7 days before the first TDR reset:".to_string());
        }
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
        for change in changes {
            details.push(format!("  {}", change.line()));
        }
        let mut kinds: Vec<crash_timeline::ChangeKind> = changes.iter().map(|c| c.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        for kind in kinds {
            steps.push(kind.undo().to_string());
        }
    }

    let recommended_fix = if !changes.is_empty() {
        "Review the recent driver/update changes before the resets, clean-reinstall the GPU driver, and check GPU thermals"
    } else {
        "Clean-reinstall the GPU driver and check GPU temperatures and power delivery"
    };

    Some(
        Issue::new(
            "crash_gpu_tdr_resets",
            module_id,
            format!(
                "GPU driver reset without a BSOD ({count_label} times in the last {GPU_TDR_DAYS} days)"
            ),
            "Hardware & Stability",
            Severity::Warning,
            RiskScore::Low,
            description,
            details.join("\n"),
            recommended_fix,
            steps,
        )
        .with_advice_only(),
    )
}

/// Groups Kernel-Processor-Power Event 37 records into distinct throttling
/// episodes.
///
/// On multi-core CPUs, a single firmware speed cap logs one Event 37 per
/// logical processor within the same second. Clustering timestamps within
/// [`CPU_THROTTLE_EPISODE_GAP_SECS`] keeps a single boot or power-adapter
/// artifact from counting as 8–32 separate incidents.
pub fn cpu_throttle_episode_times(events: &[EventRecord]) -> Vec<Option<DateTime<Utc>>> {
    let mut timed: Vec<DateTime<Utc>> = events.iter().filter_map(logged_at).collect();
    timed.sort_unstable();
    let mut episodes: Vec<Option<DateTime<Utc>>> = Vec::new();
    for ts in timed {
        let same_episode = episodes.last().and_then(|last| *last).is_some_and(|prev| {
            ts - prev <= chrono::TimeDelta::seconds(CPU_THROTTLE_EPISODE_GAP_SECS)
        });
        if !same_episode {
            episodes.push(Some(ts));
        }
    }
    let untimed = events.iter().filter(|e| logged_at(e).is_none()).count();
    episodes.extend(std::iter::repeat_n(None, untimed));
    episodes
}

/// Advice-only finding when firmware/thermal CPU throttling (Event 37) has
/// recurred in [`CPU_THROTTLE_MIN_EPISODES`] or more distinct episodes over
/// the last [`CPU_THROTTLE_DAYS`] days.
pub fn cpu_firmware_throttling_finding(module_id: &str, events: &[EventRecord]) -> Option<Issue> {
    let episodes = cpu_throttle_episode_times(events);
    if episodes.len() < CPU_THROTTLE_MIN_EPISODES {
        return None;
    }
    let episode_count = episodes.len();
    let total_label = if events.len() >= CPU_THROTTLE_LIMIT {
        format!("{} or more", events.len())
    } else {
        events.len().to_string()
    };

    let mut details = vec![
        format!(
            "Kernel-Processor-Power Event 37 episodes (last {CPU_THROTTLE_DAYS} days): {episode_count} ({total_label} per-core log entries)"
        ),
        "Recent throttling episodes:".to_string(),
    ];
    for ts in episodes.iter().rev().take(6) {
        let when = ts
            .map(|t| t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| "unknown time".to_string());
        details.push(format!("  {when}"));
    }

    Some(
        Issue::new(
            "crash_cpu_firmware_throttling",
            module_id,
            format!(
                "CPU speed was repeatedly limited by firmware ({episode_count} episodes in the last {CPU_THROTTLE_DAYS} days)"
            ),
            "Hardware & Stability",
            Severity::Warning,
            RiskScore::Low,
            "Windows logged recurring Kernel-Processor-Power Event 37 warnings: system firmware capped processor speed due to high temperatures, power-adapter or PSU limits, or BIOS power management. Reinstalling Windows will not solve firmware or thermal throttling; inspect cooling, dust, power delivery, and BIOS/UEFI firmware first.",
            details.join("\n"),
            "Check CPU cooling, fans/dust, power adapter or PSU, and BIOS/UEFI firmware updates",
            vec![
                "Monitor CPU temperatures under load and clean dust from fans, heatsinks, and vents".to_string(),
                "Check the laptop charger wattage and connector, or verify desktop PSU and motherboard VRM cooling".to_string(),
                "Update BIOS/UEFI and chipset firmware from the system or motherboard vendor".to_string(),
                "Inspect cooler mounting and thermal paste if temperatures remain high".to_string(),
            ],
        )
        .with_advice_only(),
    )
}

/// Active power scheme `PROCTHROTTLEMAX` percentages on AC (plugged in) and
/// DC (battery).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcThrottleMax {
    pub ac_percent: u32,
    pub dc_percent: u32,
}

/// Parses a `Label: 0x000000xx` hex value line from `powercfg /query`.
fn parse_powercfg_hex_line(line: &str) -> Option<u32> {
    let (_, rhs) = line.rsplit_once(':')?;
    let token = rhs.trim();
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 8 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// Parses `powercfg /query SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX`
/// language-independently.
///
/// `powercfg` localizes all descriptive text, while the setting GUID
/// (`bc5038f7-23e0-4960-96da-33abaf5935ec` / alias `PROCTHROTTLEMAX`) and the
/// hex setting indices (`0x000000xx`) stay invariant. Within the setting block
/// the range metadata (`Minimum`, `Maximum`, `Increment`, `%`) precede the two
/// index lines, with AC always second-to-last and DC always last. Inspecting
/// the last two non-empty lines directly ensures a non-hex value such as
/// `UNKNOWN` on either AC or DC fails safe (`None`) instead of shifting into
/// the preceding range metadata (`Increment: 0x00000001`).
pub fn parse_proc_throttle_max(output: &str) -> Option<ProcThrottleMax> {
    let lower = output.to_ascii_lowercase();
    let anchor = lower
        .find(PROCTHROTTLEMAX_GUID)
        .or_else(|| lower.find("procthrottlemax"))?;
    let non_empty: Vec<&str> = output[anchor..]
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if non_empty.len() < 3 {
        return None;
    }
    // In a complete setting block the line immediately preceding AC/DC is
    // metadata such as `Possible Settings units: %` (not a hex index); reject
    // three consecutive hex lines (e.g. output truncated mid-range metadata).
    if parse_powercfg_hex_line(non_empty[non_empty.len() - 3]).is_some() {
        return None;
    }
    let ac_percent = parse_powercfg_hex_line(non_empty[non_empty.len() - 2])?;
    let dc_percent = parse_powercfg_hex_line(non_empty[non_empty.len() - 1])?;
    if ac_percent > 100 || dc_percent > 100 {
        return None;
    }
    Some(ProcThrottleMax {
        ac_percent,
        dc_percent,
    })
}

/// Finding when the active AC power plan limits `PROCTHROTTLEMAX` below 100%.
///
/// Starts unselected (`is_selected = false`) with `RiskScore::Medium` because
/// laptop users sometimes configure a manual AC processor cap on purpose to
/// reduce heat or fan noise.
pub fn cpu_ac_throttle_limit_finding(module_id: &str, limit: ProcThrottleMax) -> Option<Issue> {
    if limit.ac_percent >= 100 {
        return None;
    }
    let mut issue = Issue::new(
        "crash_cpu_ac_throttle_limit",
        module_id,
        format!(
            "Active AC power plan limits maximum CPU state to {}%",
            limit.ac_percent
        ),
        "Hardware & Stability",
        Severity::Warning,
        RiskScore::Medium,
        format!(
            "The active Windows power plan caps maximum processor state (PROCTHROTTLEMAX) on AC power to {}% instead of 100%, which reduces CPU speed and disables turbo boost while plugged in. This repair starts unticked because some laptop users set a lower cap intentionally to reduce temperatures or fan noise.",
            limit.ac_percent
        ),
        format!(
            "Setting: SUB_PROCESSOR / PROCTHROTTLEMAX ({PROCTHROTTLEMAX_GUID})\nCurrent AC limit: {}% (0x{:08X})\nCurrent DC (battery) limit: {}% (0x{:08X})\nExpected AC limit: 100% (0x00000064)",
            limit.ac_percent, limit.ac_percent, limit.dc_percent, limit.dc_percent
        ),
        format!(
            "Raise the active AC power plan's maximum processor state from {}% back to 100%",
            limit.ac_percent
        ),
        vec![
            "Run 'powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100'"
                .to_string(),
            "Activate the updated plan with 'powercfg /setactive SCHEME_CURRENT'".to_string(),
            "Verify that the AC maximum processor state reads back as 100%".to_string(),
        ],
    )
    .with_pace(RepairPace::Quick);
    issue.is_selected = false;
    Some(issue)
}

#[cfg(test)]
#[path = "crash_analysis_tests.rs"]
mod tests;
