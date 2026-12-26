//! Windows Search Index (`Windows.edb`) health diagnostics and opt-in rebuild.

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_fix_step, send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, event_query, logged_at, read_events};
use crate::utils::registry::{
    BackupSpec, InMemoryRegistryStore, RegData, RegView, RegistryStore, SafeRegistry,
    WindowsRegistryStore,
};
use crate::utils::service::{
    self, RestartOutcome, SERVICE_DISABLED, ScopedStopError, ScopedStopOutput, ScopedStopPolicy,
};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

pub const SEARCH_INDEX_CORRUPT_ID: &str = "search_index_corrupt";
pub const WSEARCH_SERVICE: &str = "WSearch";
pub const WINDOWS_SEARCH_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows Search";
pub const SETUP_COMPLETED_VALUE: &str = "SetupCompletedSuccessfully";
pub const ESENT_PROVIDER: &str = "ESENT";
pub const WSEARCH_EVENT_PROVIDER: &str = "Microsoft-Windows-Search";
pub const ESENT_CORRUPTION_EVENT_IDS: [u32; 4] = [454, 467, 474, 490];
pub const SEARCH_LOOKBACK_DAYS: u64 = 14;
const SEARCH_EVENT_LIMIT: usize = 50;
pub const SEARCH_SERVICE_ERROR_MIN_EVENTS: usize = 3;
/// Non-error index reset/creation events; `1009` is excluded because it is a Level-2 Error.
pub const WSEARCH_REBUILD_EVENT_IDS: [u32; 5] = [1004, 1005, 1008, 1010, 3041];
#[cfg(windows)]
const REBUILD_TS_VALUE: &str = "SearchIndexRebuiltAt";

pub type EdbCreatedProbe = Arc<dyn Fn() -> Option<DateTime<Utc>> + Send + Sync>;
pub type SearchClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

const WSEARCH_NC: &str =
    "Windows Search Index was not checked: the WSearch service start type could not be read.";
const ESENT_NC: &str = "Windows Search database corruption events (ESENT) were not checked: the Application event log could not be read.";
const WSEARCH_ERR_NC: &str = "Windows Search Service error events were not checked: the Application event log could not be read.";

fn app_query(xpath: &str, max: usize) -> Vec<String> {
    let ms = SEARCH_LOOKBACK_DAYS * 86_400_000;
    event_query(
        "Application",
        &format!("{xpath} and TimeCreated[timediff(@SystemTime) <= {ms}]"),
        max,
    )
}
pub fn esent_corruption_query() -> Vec<String> {
    app_query(
        &format!(
            "Provider[@Name='{ESENT_PROVIDER}'] and (EventID=454 or EventID=467 or EventID=474 or EventID=490)"
        ),
        SEARCH_EVENT_LIMIT,
    )
}
pub fn wsearch_errors_query() -> Vec<String> {
    app_query(
        &format!("Provider[@Name='{WSEARCH_EVENT_PROVIDER}'] and (Level=1 or Level=2)"),
        SEARCH_EVENT_LIMIT,
    )
}
pub fn wsearch_rebuild_query() -> Vec<String> {
    let ids = WSEARCH_REBUILD_EVENT_IDS
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    app_query(
        &format!("Provider[@Name='{WSEARCH_EVENT_PROVIDER}'] and ({ids})"),
        10,
    )
}
pub fn latest_wsearch_rebuild_event(events: &[EventRecord]) -> Option<DateTime<Utc>> {
    events
        .iter()
        .filter(|e| {
            e.provider.eq_ignore_ascii_case(WSEARCH_EVENT_PROVIDER)
                && WSEARCH_REBUILD_EVENT_IDS.contains(&e.event_id)
                && !matches!(e.level, Some(1 | 2))
        })
        .filter_map(logged_at)
        .max()
}
/// Keeps events logged strictly after `cutoff`, retaining untimed events.
pub fn filter_events_after_cutoff(
    events: Vec<EventRecord>,
    cutoff: Option<DateTime<Utc>>,
) -> Vec<EventRecord> {
    match cutoff {
        Some(c) => events
            .into_iter()
            .filter(|ev| logged_at(ev).is_none_or(|ts| ts > c))
            .collect(),
        None => events,
    }
}

fn default_app_dir(data_dir: Option<&str>) -> PathBuf {
    let pd = crate::utils::known_folders::program_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let base = data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| {
            let t = raw.trim_end_matches(['\\', '/']);
            if !t.contains('%') {
                return Some(PathBuf::from(t));
            }
            let rest = t
                .get(.."%programdata%".len())
                .filter(|h| h.eq_ignore_ascii_case("%programdata%"))?;
            let tail = t[rest.len()..].trim_start_matches(['\\', '/']);
            (!tail.contains('%')).then(|| pd.join(tail))
        })
        .unwrap_or_else(|| pd.join(r"Microsoft\Search\Data"));
    base.join(r"Applications\Windows")
}

fn edb_created_at(app_dir: &Path) -> Option<DateTime<Utc>> {
    // Check both legacy ESENT (Windows.edb) and Windows 11 SQLite (Windows.db).
    ["Windows.edb", "Windows.db"]
        .into_iter()
        .filter_map(|n| {
            std::fs::metadata(app_dir.join(n))
                .ok()?
                .created()
                .ok()
                .map(DateTime::<Utc>::from)
        })
        .max()
}

/// Filters out unrelated ESENT databases (e.g. `DataStore.edb`, `srudb.dat`).
pub fn is_search_esent_corruption(e: &EventRecord) -> bool {
    e.provider.eq_ignore_ascii_case(ESENT_PROVIDER)
        && ESENT_CORRUPTION_EVENT_IDS.contains(&e.event_id)
        && e.data.iter().any(|(_, v)| {
            let l = v.to_ascii_lowercase();
            l.contains("windows.edb") || l.contains("searchindexer")
        })
}
pub fn is_wsearch_service_error(e: &EventRecord) -> bool {
    e.provider.eq_ignore_ascii_case(WSEARCH_EVENT_PROVIDER) && matches!(e.level, Some(1 | 2))
}
pub fn filter_search_esent_events(ev: &[EventRecord]) -> Vec<EventRecord> {
    ev.iter()
        .filter(|e| is_search_esent_corruption(e))
        .cloned()
        .collect()
}
pub fn filter_wsearch_error_events(ev: &[EventRecord]) -> Vec<EventRecord> {
    ev.iter()
        .filter(|e| is_wsearch_service_error(e))
        .cloned()
        .collect()
}

pub fn search_index_finding(
    mod_id: &str,
    esent: &[EventRecord],
    svc_err: &[EventRecord],
    auto_backup: bool,
) -> Option<Issue> {
    let has_esent = !esent.is_empty();
    if !has_esent && svc_err.len() < SEARCH_SERVICE_ERROR_MIN_EVENTS {
        return None;
    }
    let (sev, title, desc) = if has_esent {
        (
            Severity::Critical,
            format!(
                "Windows Search database (Windows.edb) corruption detected ({} ESENT event(s))",
                esent.len()
            ),
            "Windows logged ESENT Jet database corruption errors for SearchIndexer / Windows.edb in the Application log. A corrupted search index causes missing or broken Start menu, Explorer, and Outlook search results and high background CPU/disk usage. Rebuilding the index triggers Windows Search to recreate Windows.edb cleanly in the background.",
        )
    } else {
        (
            Severity::Warning,
            format!(
                "Recurring Windows Search Service errors ({} errors in the last {SEARCH_LOOKBACK_DAYS} days)",
                svc_err.len()
            ),
            "Windows Search Service logged recurring Critical/Error events in the Application log. Persistent indexer failures often indicate a damaged Windows.edb catalog that can be resolved by triggering a clean index rebuild.",
        )
    };
    let mut details = Vec::new();
    if has_esent {
        let mut by_id: BTreeMap<u32, usize> = BTreeMap::new();
        for ev in esent {
            *by_id.entry(ev.event_id).or_insert(0) += 1;
        }
        let bd = by_id
            .iter()
            .map(|(id, c)| format!("Event {id} x{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        details.push(format!("ESENT Windows.edb / SearchIndexer events (last {SEARCH_LOOKBACK_DAYS} days): {} ({bd})", esent.len()));
        details.extend(esent.iter().take(5).map(|ev| format!("  {}", ev.summary())));
    }
    if !svc_err.is_empty() {
        details.push(format!(
            "Windows Search Service Level 1/2 errors (last {SEARCH_LOOKBACK_DAYS} days): {}",
            svc_err.len()
        ));
        details.extend(
            svc_err
                .iter()
                .take(5)
                .map(|ev| format!("  {}", ev.summary())),
        );
    }
    details.push(format!(
        "Rebuild trigger: {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} = 0 (REG_DWORD)"
    ));
    let mut steps =
        vec!["Stop the Windows Search service (WSearch) and verify it stopped via sc query".into()];
    if auto_backup {
        steps.push(format!("Create an HKLM-anchored registry backup of {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE}"));
    }
    steps.extend([format!("Set {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} to 0 (REG_DWORD) and read it back"), "Start WSearch again and verify it is running so Windows rebuilds Windows.edb in the background".into()]);
    let mut issue = Issue::new(SEARCH_INDEX_CORRUPT_ID, mod_id, title, "Windows Search", sev, RiskScore::High, desc, details.join("\n"), "Trigger a clean Windows Search index rebuild (re-indexing runs in the background and may temporarily increase disk/CPU usage)", steps)
        .with_repair_phase(RepairPhase::PoliciesAndServices)
        .with_fix_kind("search_index_corrupt")
        .with_pace(RepairPace::Quick)
        .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    Some(issue)
}

pub struct SearchIndexModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    registry: Arc<dyn RegistryStore>,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
    edb_created: Option<EdbCreatedProbe>,
    clock: SearchClock,
    last_rebuilt_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    rebuild_marker_path: Option<PathBuf>,
}

impl SearchIndexModule {
    pub fn new(config: ModuleConfig) -> Self {
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemCommandRunner::new());
        let reg: Arc<dyn RegistryStore> = Arc::new(WindowsRegistryStore::live(runner.clone()));
        Self::with_runner(config, runner).with_registry(reg)
    }
    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            runner,
            registry: Arc::new(InMemoryRegistryStore::new()),
            backup_dir: RegBackupManager::new().backup_dir().into(),
            not_checked: Default::default(),
            edb_created: None,
            clock: Arc::new(Utc::now),
            last_rebuilt_at: Arc::new(Mutex::new(None)),
            rebuild_marker_path: None,
        }
    }
    pub fn with_registry(mut self, r: Arc<dyn RegistryStore>) -> Self {
        self.registry = r;
        self
    }
    pub fn with_backup_dir(mut self, d: PathBuf) -> Self {
        self.backup_dir = d;
        self
    }
    pub fn with_edb_created(mut self, p: EdbCreatedProbe) -> Self {
        self.edb_created = Some(p);
        self
    }
    pub fn with_clock(mut self, c: SearchClock) -> Self {
        self.clock = c;
        self
    }
    pub fn with_rebuild_marker(mut self, p: PathBuf) -> Self {
        self.rebuild_marker_path = Some(p);
        self
    }
    fn safe_reg(&self) -> SafeRegistry {
        SafeRegistry::new(Arc::clone(&self.registry))
            .with_backup_dir(self.backup_dir.clone())
            .with_auto_backup(self.config.auto_backup_registry)
    }

    fn record_rebuild(&self, when: DateTime<Utc>) {
        if let Ok(mut g) = self.last_rebuilt_at.lock() {
            *g = (*g).max(Some(when));
        }
        if let Some(p) = &self.rebuild_marker_path {
            if let Some(par) = p.parent() {
                let _ = std::fs::create_dir_all(par);
            }
            let _ = std::fs::write(p, when.to_rfc3339());
            return;
        }
        #[cfg(windows)]
        if !cfg!(test)
            && self.registry.is_live_host()
            && let Ok(k) =
                crate::utils::acl::create_admin_only_key(crate::safety::reg_backup::MACHINE_KEY)
        {
            let _ = k.set_value(REBUILD_TS_VALUE, &when.to_rfc3339());
        }
    }

    async fn read_rebuild_ts(&self) -> Option<DateTime<Utc>> {
        let parse = |s: &str| {
            DateTime::parse_from_rfc3339(s.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        };
        if let Some(p) = &self.rebuild_marker_path {
            return parse(&std::fs::read_to_string(p).ok()?);
        }
        #[cfg(windows)]
        if !cfg!(test) && self.registry.is_live_host() {
            let k = format!(r"HKLM\{}", crate::safety::reg_backup::MACHINE_KEY);
            return parse(
                &self
                    .safe_reg()
                    .read_value(&k, REBUILD_TS_VALUE, RegView::Wow64_64)
                    .await
                    .ok()??
                    .data,
            );
        }
        None
    }

    async fn probe_edb(&self) -> Option<DateTime<Utc>> {
        if let Some(p) = &self.edb_created {
            return (p)();
        }
        if cfg!(test) || !self.registry.is_live_host() {
            return None;
        }
        let dir = self
            .safe_reg()
            .read_value(WINDOWS_SEARCH_KEY, "DataDirectory", RegView::Default)
            .await
            .ok()
            .flatten()
            .map(|v| v.data);
        edb_created_at(&default_app_dir(dir.as_deref()))
    }

    async fn post_rebuild_cutoff(&self, dbg: &DebugTrace) -> Option<DateTime<Utc>> {
        let mem = self.last_rebuilt_at.lock().ok().and_then(|g| *g);
        let q = wsearch_rebuild_query();
        let args: Vec<&str> = q.iter().map(String::as_str).collect();
        let ev = read_events(
            dbg.run(&self.runner, "wevtutil.exe", &args, Duration::from_secs(10))
                .await,
        )
        .ok()
        .and_then(|e| latest_wsearch_rebuild_event(&e));
        [
            mem,
            self.read_rebuild_ts().await,
            self.probe_edb().await,
            ev,
        ]
        .into_iter()
        .flatten()
        .max()
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_filtered(
        &self,
        dbg: &DebugTrace,
        query: Vec<String>,
        cutoff: Option<DateTime<Utc>>,
        filter: fn(&[EventRecord]) -> Vec<EventRecord>,
        key: &str,
        nc: &str,
        warn: &str,
    ) -> Vec<EventRecord> {
        let args: Vec<&str> = query.iter().map(String::as_str).collect();
        match read_events(
            dbg.run(&self.runner, "wevtutil.exe", &args, Duration::from_secs(15))
                .await,
        ) {
            Ok(ev) => {
                let f = filter_events_after_cutoff(filter(&ev), cutoff);
                dbg.kv(key, f.len().to_string()).await;
                f
            }
            Err(err) => {
                self.not_checked.push(nc);
                dbg.warn(format!("{warn}: {err}")).await;
                Vec::new()
            }
        }
    }

    async fn rebuild_search_index(
        &self,
        progress_tx: Option<&Sender<FixProgress>>,
    ) -> Result<String, String> {
        let tx = progress_tx.cloned();
        let step = async |msg: &str| send_fix_step(&tx, SEARCH_INDEX_CORRUPT_ID, msg).await;
        if self.config.auto_restart_services {
            step("Stopping WSearch and verifying stopped state...").await;
        }
        let safe_reg = self.safe_reg();
        let policy = ScopedStopPolicy {
            auto_restart_services: self.config.auto_restart_services,
            require_enabled: true,
        };
        let out = service::with_stopped_services(
            self.runner.clone(),
            &[WSEARCH_SERVICE],
            policy,
            || async {
                if self.config.auto_backup_registry {
                    step("Backing up Windows Search SetupCompletedSuccessfully registry value...")
                        .await;
                }
                step("Setting SetupCompletedSuccessfully = 0 (REG_DWORD)...").await;
                let spec = BackupSpec::value_or_key(
                    WINDOWS_SEARCH_KEY,
                    SETUP_COMPLETED_VALUE,
                    RegView::Default,
                    "Before triggering Windows Search index rebuild",
                );
                safe_reg
                    .set_value_verified(
                        WINDOWS_SEARCH_KEY,
                        SETUP_COMPLETED_VALUE,
                        &RegData::Dword(0),
                        RegView::Default,
                        Some(spec),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                step("Starting WSearch and verifying running state...").await;
                Ok::<(), String>(())
            },
        )
        .await;
        let note = |r: &RestartOutcome| {
            r.error_note(
                "WSearch was started again cleanly.",
                "Start WSearch manually or restart Windows.",
                "Start WSearch manually or restart Windows.",
            )
        };
        let ScopedStopOutput { restart, .. } = out.map_err(|e| match e {
            ScopedStopError::RestartDisallowed => "Skipped: rebuilding the Windows Search index requires stopping and restarting WSearch. Turn on 'Restart services automatically' in the settings.".into(),
            ScopedStopError::NotInstalled(_) => "Aborted: the Windows Search service (WSearch) is not installed on this system.".into(),
            ScopedStopError::Disabled(_) => "Aborted: the Windows Search service (WSearch) is disabled. Re-enable WSearch first before rebuilding the search index.".into(),
            ScopedStopError::ConfigQueryFailed { error, .. } => error,
            ScopedStopError::StopFailed { error, restart } => format!("Aborted: {error}, so {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} was not modified. {}", note(&restart)),
            ScopedStopError::WorkFailed { error, restart } => format!("{error} {}", note(&restart)),
        })?;
        match restart {
            RestartOutcome::AllRunning => {}
            RestartOutcome::NotRunning(nr) => {
                return Err(format!(
                    "{WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} was set to 0, but the following service(s) did not start again: {}. Start WSearch manually or restart Windows to begin re-indexing.",
                    RestartOutcome::format_not_running(&nr)
                ));
            }
            RestartOutcome::VerifyFailed(e) => return Err(e),
        }
        self.record_rebuild((self.clock)());
        let bnote = if self.config.auto_backup_registry {
            " The previous registry value was saved to the registry backups."
        } else {
            ""
        };
        Ok(format!(
            "Triggered a clean Windows Search index rebuild ({WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} = 0 verified) and confirmed WSearch is running. Windows will rebuild Windows.edb in the background.{bnote}"
        ))
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for SearchIndexModule {
    fn id(&self) -> &'static str {
        "search_index"
    }
    fn name(&self) -> &'static str {
        "Windows Search Index"
    }
    fn description(&self) -> &'static str {
        "Detects Windows.edb ESENT corruption and recurring Windows Search Service indexing errors"
    }
    fn icon(&self) -> &'static str {
        "[SRC]"
    }
    fn not_checked(&self) -> Vec<String> {
        self.not_checked.notes()
    }

    async fn scan(
        &self,
        progress_tx: Option<Sender<ModuleProgress>>,
    ) -> Result<Vec<Issue>, String> {
        self.not_checked.clear();
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);
        let prog = async |pct, msg: &str, d: Option<&str>| {
            send_progress(&progress_tx, self.id(), pct, msg, d).await
        };
        prog(
            15,
            "Checking Windows Search service (WSearch) configuration...",
            Some("Querying WSearch start type via sc qc..."),
        )
        .await;
        match service::start_type(&*self.runner, WSEARCH_SERVICE).await {
            Ok(Some(SERVICE_DISABLED)) => {
                dbg.kv("wsearch_start_type", "4 (disabled; skipped)").await;
                prog(
                    100,
                    "Windows Search is disabled — index check skipped",
                    Some("WSearch is intentionally disabled; handled by Tweaks & Policies."),
                )
                .await;
                return Ok(Vec::new());
            }
            Ok(None) => {
                dbg.kv("wsearch_start_type", "not installed (skipped)")
                    .await;
                prog(100, "Windows Search service not installed — skipped", None).await;
                return Ok(Vec::new());
            }
            Ok(Some(st)) => dbg.kv("wsearch_start_type", st.to_string()).await,
            Err(err) => {
                self.not_checked.push(WSEARCH_NC);
                dbg.warn(format!("Could not read WSearch start type: {err}"))
                    .await;
                prog(100, "Windows Search Index not checked", Some(&err)).await;
                return Ok(Vec::new());
            }
        }
        // Skip while a triggered rebuild is actively running (`SetupCompletedSuccessfully == 0`).
        if let Ok(Some(val)) = self
            .safe_reg()
            .read_value(WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE, RegView::Default)
            .await
        {
            if val.number() == Some(0) {
                dbg.kv(
                    "setup_completed_successfully",
                    "0 (index rebuild in progress; skipped)",
                )
                .await;
                prog(100, "Windows Search index rebuild is currently in progress — check skipped", Some("SetupCompletedSuccessfully is 0; waiting for Windows Search to finish rebuilding.")).await;
                return Ok(Vec::new());
            }
            dbg.kv("setup_completed_successfully", val.data).await;
        }
        let cutoff = self.post_rebuild_cutoff(&dbg).await;
        if let Some(ts) = cutoff {
            dbg.kv("post_rebuild_cutoff_utc", ts.to_rfc3339()).await;
        }
        prog(
            45,
            "Checking Application log for ESENT Windows.edb corruption...",
            Some("Querying ESENT Events 454, 467, 474, 490 via wevtutil XML..."),
        )
        .await;
        let esent = self
            .query_filtered(
                &dbg,
                esent_corruption_query(),
                cutoff,
                filter_search_esent_events,
                "search_esent_corruption_events",
                ESENT_NC,
                "ESENT corruption query failed",
            )
            .await;
        prog(
            75,
            "Checking Application log for recurring Windows Search Service errors...",
            Some("Querying Windows Search Service Level 1/2 errors via wevtutil XML..."),
        )
        .await;
        let errs = self
            .query_filtered(
                &dbg,
                wsearch_errors_query(),
                cutoff,
                filter_wsearch_error_events,
                "wsearch_service_errors",
                WSEARCH_ERR_NC,
                "Windows Search Service error query failed",
            )
            .await;
        prog(100, "Windows Search Index diagnostics complete", None).await;
        Ok(
            search_index_finding(self.id(), &esent, &errs, self.config.auto_backup_registry)
                .into_iter()
                .collect(),
        )
    }

    async fn fix(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<String, String> {
        match issue_id {
            SEARCH_INDEX_CORRUPT_ID => self.rebuild_search_index(progress_tx.as_ref()).await,
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }
}

#[cfg(test)]
#[path = "search_index_tests.rs"]
mod tests;
