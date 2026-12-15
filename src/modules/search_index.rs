//! Windows Search Index (`Windows.edb`) health diagnostics and opt-in rebuild.
//!
//! Detects Jet/ESE database corruption logged by `ESENT` (Application log
//! Events `454`, `467`, `474`, `490` referencing `Windows.edb` or
//! `SearchIndexer`) as well as recurring `Windows Search Service` error events
//! (`Level=1` or `Level=2`). All event queries use language-neutral XML
//! (`wevtutil qe ... /f:xml`).
//!
//! If the `WSearch` service is intentionally disabled (or absent on the current
//! Windows edition), this module stays silent because disabled services are
//! handled by `tweaks`.
//!
//! The opt-in repair (`RiskScore::High`, unselected by default) triggers a
//! clean Windows Search index rebuild by stopping `WSearch`, creating an
//! HKLM-anchored registry backup of
//! `HKLM\SOFTWARE\Microsoft\Windows Search\SetupCompletedSuccessfully`, writing
//! `SetupCompletedSuccessfully = 0` (`REG_DWORD`), reading the value back, and
//! starting `WSearch` again. If any step fails after `WSearch` has been
//! stopped, `WSearch` is always started back up inline before returning an
//! error.

use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::modules::{
    DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress, send_fix_step, send_progress,
};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::event_xml::{EventRecord, event_query, logged_at, read_events};
use crate::utils::registry;
use crate::utils::service::{self, SERVICE_DISABLED, StartAgain};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Finding ID for Windows Search Index corruption / recurring indexing failures.
pub const SEARCH_INDEX_CORRUPT_ID: &str = "search_index_corrupt";

/// Service name for Windows Search.
pub const WSEARCH_SERVICE: &str = "WSearch";

/// Registry key storing the Windows Search setup/index completion flag.
pub const WINDOWS_SEARCH_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows Search";

/// `REG_DWORD` value set to `0` to trigger a clean `Windows.edb` rebuild when
/// `WSearch` restarts.
pub const SETUP_COMPLETED_VALUE: &str = "SetupCompletedSuccessfully";

/// Application event-log provider for ESE/Jet database engine events.
pub const ESENT_PROVIDER: &str = "ESENT";

/// Application event-log XML `Provider/@Name` for Windows Search Service events.
///
/// Event Viewer displays `EventSourceName="Windows Search Service"`, whereas
/// the XML `<Provider Name='Microsoft-Windows-Search' .../>` attribute used by
/// `wevtutil` XPath queries and `EventRecord::provider` is
/// `"Microsoft-Windows-Search"`.
pub const WSEARCH_EVENT_PROVIDER: &str = "Microsoft-Windows-Search";

/// ESENT database corruption / recovery failure Event IDs for `Windows.edb`:
/// - `454`: Database recovery / restore failed with unexpected error
/// - `467`: Database corruption detected
/// - `474`: Database page read verification failed (checksum/page corruption)
/// - `490`: Attempt to open database file failed
pub const ESENT_CORRUPTION_EVENT_IDS: [u32; 4] = [454, 467, 474, 490];

/// How far back Application log events are queried (14 days).
pub const SEARCH_LOOKBACK_DAYS: u64 = 14;

/// Maximum events read per Application log query.
const SEARCH_EVENT_LIMIT: usize = 50;

/// Minimum recurring `Windows Search Service` Level 1/2 errors within the
/// lookback window required to raise a finding on their own (a single isolated
/// error on shutdown or boot is ignored).
pub const SEARCH_SERVICE_ERROR_MIN_EVENTS: usize = 3;

/// `Microsoft-Windows-Search` Application log Event IDs emitted when Windows
/// Search creates or resets the search index:
/// - `1008`: Windows Search service is creating the new search index
/// - `1009`: Windows Search service has reset the index
pub const WSEARCH_REBUILD_EVENT_IDS: [u32; 2] = [1008, 1009];

/// Registry value under `HKLM\SOFTWARE\WinMedic` storing the UTC RFC 3339
/// timestamp of the last WinMedic-triggered search index rebuild.
#[cfg(windows)]
const REBUILD_TIMESTAMP_VALUE: &str = "SearchIndexRebuiltAt";

/// Injectable probe returning the creation time of `Windows.edb`, if known.
pub type EdbCreatedProbe = Arc<dyn Fn() -> Option<DateTime<Utc>> + Send + Sync>;

/// Injectable UTC clock for deterministic rebuild timestamp recording in tests.
pub type SearchClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

const WSEARCH_SERVICE_NOT_CHECKED: &str =
    "Windows Search Index was not checked: the WSearch service start type could not be read.";
const ESENT_NOT_CHECKED: &str = "Windows Search database corruption events (ESENT) were not checked: the Application event log could not be read.";
const WSEARCH_EVENTS_NOT_CHECKED: &str = "Windows Search Service error events were not checked: the Application event log could not be read.";

/// `wevtutil` arguments for ESENT database corruption events (`454`, `467`,
/// `474`, `490`) in the Application log over the last [`SEARCH_LOOKBACK_DAYS`]
/// days, returned as language-neutral XML.
pub fn esent_corruption_query() -> Vec<String> {
    let lookback_ms = SEARCH_LOOKBACK_DAYS * 86_400_000;
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{ESENT_PROVIDER}'] and (EventID=454 or EventID=467 or EventID=474 or EventID=490) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
        ),
        SEARCH_EVENT_LIMIT,
    )
}

/// `wevtutil` arguments for `Windows Search Service` Critical/Error events
/// (`Level=1` or `Level=2`) in the Application log over the last
/// [`SEARCH_LOOKBACK_DAYS`] days, returned as language-neutral XML.
pub fn wsearch_errors_query() -> Vec<String> {
    let lookback_ms = SEARCH_LOOKBACK_DAYS * 86_400_000;
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{WSEARCH_EVENT_PROVIDER}'] and (Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
        ),
        SEARCH_EVENT_LIMIT,
    )
}

/// `wevtutil` arguments for `Windows Search Service` index creation/reset
/// events (`1008`, `1009`) in the Application log over the last
/// [`SEARCH_LOOKBACK_DAYS`] days, used to establish a post-rebuild cutoff.
pub fn wsearch_rebuild_query() -> Vec<String> {
    let lookback_ms = SEARCH_LOOKBACK_DAYS * 86_400_000;
    event_query(
        "Application",
        &format!(
            "Provider[@Name='{WSEARCH_EVENT_PROVIDER}'] and (EventID=1008 or EventID=1009) and TimeCreated[timediff(@SystemTime) <= {lookback_ms}]"
        ),
        10,
    )
}

/// Return the newest timestamp among `Microsoft-Windows-Search` index
/// creation/reset events (`1008` / `1009`).
pub fn latest_wsearch_rebuild_event(events: &[EventRecord]) -> Option<DateTime<Utc>> {
    events
        .iter()
        .filter(|e| {
            e.provider.eq_ignore_ascii_case(WSEARCH_EVENT_PROVIDER)
                && WSEARCH_REBUILD_EVENT_IDS.contains(&e.event_id)
        })
        .filter_map(logged_at)
        .max()
}

/// Keep only events logged strictly after `cutoff` (preserving events whose
/// timestamp could not be parsed so untimed errors are never silently dropped).
pub fn filter_events_after_cutoff(
    events: Vec<EventRecord>,
    cutoff: Option<DateTime<Utc>>,
) -> Vec<EventRecord> {
    let Some(cutoff) = cutoff else {
        return events;
    };
    events
        .into_iter()
        .filter(|ev| logged_at(ev).is_none_or(|ts| ts > cutoff))
        .collect()
}

fn default_windows_search_app_dir(data_dir: Option<&str>) -> PathBuf {
    let program_data = crate::utils::known_folders::program_data()
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let base = data_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| {
            let trimmed = raw.trim_end_matches(['\\', '/']);
            if !trimmed.contains('%') {
                return Some(PathBuf::from(trimmed));
            }
            let prefix = "%programdata%";
            if trimmed
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                let rest = trimmed[prefix.len()..].trim_start_matches(['\\', '/']);
                if !rest.contains('%') {
                    return Some(program_data.join(rest));
                }
            }
            None
        })
        .unwrap_or_else(|| program_data.join(r"Microsoft\Search\Data"));
    base.join(r"Applications\Windows")
}

fn windows_edb_created_at(app_dir: &Path) -> Option<DateTime<Utc>> {
    // Check both legacy ESENT (Windows.edb) and Windows 11 SQLite (Windows.db)
    // catalog files and take the newest creation timestamp.
    ["Windows.edb", "Windows.db"]
        .into_iter()
        .filter_map(|name| {
            std::fs::metadata(app_dir.join(name))
                .ok()?
                .created()
                .ok()
                .map(DateTime::<Utc>::from)
        })
        .max()
}

/// Whether an ESENT `EventRecord` is one of the corruption IDs (`454`, `467`,
/// `474`, `490`) AND references `Windows.edb` or `SearchIndexer` in its
/// `EventData` payloads.
///
/// Unrelated ESENT databases (such as `DataStore.edb`, `srudb.dat`, or
/// `WebCacheV01.dat`) are filtered out so they never trigger a Windows Search
/// index rebuild.
pub fn is_search_esent_corruption(event: &EventRecord) -> bool {
    if !event.provider.eq_ignore_ascii_case(ESENT_PROVIDER)
        || !ESENT_CORRUPTION_EVENT_IDS.contains(&event.event_id)
    {
        return false;
    }
    event.data.iter().any(|(_, value)| {
        let lower = value.to_ascii_lowercase();
        lower.contains("windows.edb") || lower.contains("searchindexer")
    })
}

/// Whether an `EventRecord` is a Critical or Error (`Level` 1 or 2) event from
/// `Windows Search Service`.
pub fn is_wsearch_service_error(event: &EventRecord) -> bool {
    event.provider.eq_ignore_ascii_case(WSEARCH_EVENT_PROVIDER)
        && matches!(event.level, Some(1 | 2))
}

/// Filter `events` down to `ESENT` corruption events belonging to Windows
/// Search (`Windows.edb` / `SearchIndexer`).
pub fn filter_search_esent_events(events: &[EventRecord]) -> Vec<EventRecord> {
    events
        .iter()
        .filter(|e| is_search_esent_corruption(e))
        .cloned()
        .collect()
}

/// Filter `events` down to `Windows Search Service` Level 1/2 error events.
pub fn filter_wsearch_error_events(events: &[EventRecord]) -> Vec<EventRecord> {
    events
        .iter()
        .filter(|e| is_wsearch_service_error(e))
        .cloned()
        .collect()
}

/// Build the opt-in [`Issue`] when Windows Search database corruption or
/// recurring service errors are detected, or `None` when evidence is below
/// threshold.
pub fn search_index_finding(
    module_id: &str,
    esent_events: &[EventRecord],
    service_errors: &[EventRecord],
    auto_backup_registry: bool,
) -> Option<Issue> {
    let has_esent_corruption = !esent_events.is_empty();
    let has_recurring_errors = service_errors.len() >= SEARCH_SERVICE_ERROR_MIN_EVENTS;
    if !has_esent_corruption && !has_recurring_errors {
        return None;
    }

    let (severity, title, description) = if has_esent_corruption {
        (
            Severity::Critical,
            format!(
                "Windows Search database (Windows.edb) corruption detected ({} ESENT event(s))",
                esent_events.len()
            ),
            "Windows logged ESENT Jet database corruption errors for SearchIndexer / Windows.edb in the Application log. A corrupted search index causes missing or broken Start menu, Explorer, and Outlook search results and high background CPU/disk usage. Rebuilding the index triggers Windows Search to recreate Windows.edb cleanly in the background.".to_string(),
        )
    } else {
        (
            Severity::Warning,
            format!(
                "Recurring Windows Search Service errors ({} errors in the last {SEARCH_LOOKBACK_DAYS} days)",
                service_errors.len()
            ),
            "Windows Search Service logged recurring Critical/Error events in the Application log. Persistent indexer failures often indicate a damaged Windows.edb catalog that can be resolved by triggering a clean index rebuild.".to_string(),
        )
    };

    let mut details = Vec::new();
    if has_esent_corruption {
        let mut by_id: BTreeMap<u32, usize> = BTreeMap::new();
        for ev in esent_events {
            *by_id.entry(ev.event_id).or_insert(0) += 1;
        }
        let breakdown = by_id
            .iter()
            .map(|(id, count)| format!("Event {id} x{count}"))
            .collect::<Vec<_>>()
            .join(", ");
        details.push(format!(
            "ESENT Windows.edb / SearchIndexer events (last {SEARCH_LOOKBACK_DAYS} days): {} ({breakdown})",
            esent_events.len()
        ));
        for ev in esent_events.iter().take(5) {
            details.push(format!("  {}", ev.summary()));
        }
    }
    if !service_errors.is_empty() {
        details.push(format!(
            "Windows Search Service Level 1/2 errors (last {SEARCH_LOOKBACK_DAYS} days): {}",
            service_errors.len()
        ));
        for ev in service_errors.iter().take(5) {
            details.push(format!("  {}", ev.summary()));
        }
    }
    details.push(format!(
        "Rebuild trigger: {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} = 0 (REG_DWORD)"
    ));

    let mut fix_steps = vec![
        "Stop the Windows Search service (WSearch) and verify it stopped via sc query".to_string(),
    ];
    if auto_backup_registry {
        fix_steps.push(format!(
            "Create an HKLM-anchored registry backup of {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE}"
        ));
    }
    fix_steps.push(format!(
        "Set {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} to 0 (REG_DWORD) and read it back"
    ));
    fix_steps.push(
        "Start WSearch again and verify it is running so Windows rebuilds Windows.edb in the background"
            .to_string(),
    );

    let mut issue = Issue::new(
        SEARCH_INDEX_CORRUPT_ID,
        module_id,
        title,
        "Windows Search",
        severity,
        RiskScore::High,
        description,
        details.join("\n"),
        "Trigger a clean Windows Search index rebuild (re-indexing runs in the background and may temporarily increase disk/CPU usage)",
        fix_steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_pace(RepairPace::Quick)
    .with_benefit(RepairBenefit::WindowsParts);
    issue.is_selected = false;
    Some(issue)
}

/// Diagnostic module checking Windows Search Index (`Windows.edb`) health and
/// offering an opt-in index rebuild.
pub struct SearchIndexModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    backup_dir: PathBuf,
    not_checked: crate::modules::Unchecked,
    edb_created: Option<EdbCreatedProbe>,
    clock: SearchClock,
    last_rebuilt_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    rebuild_marker_path: Option<PathBuf>,
}

impl SearchIndexModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner(config, Arc::new(SystemCommandRunner::new()))
    }

    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            config,
            runner,
            backup_dir: RegBackupManager::new().backup_dir().to_path_buf(),
            not_checked: Default::default(),
            edb_created: None,
            clock: Arc::new(Utc::now),
            last_rebuilt_at: Arc::new(Mutex::new(None)),
            rebuild_marker_path: None,
        }
    }

    /// For tests: redirect registry backups and anchors to a temporary folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
    }

    /// For tests: override `Windows.edb` creation-time probing without touching
    /// host files.
    pub fn with_edb_created(mut self, probe: EdbCreatedProbe) -> Self {
        self.edb_created = Some(probe);
        self
    }

    /// For tests: override the UTC clock used to timestamp triggered rebuilds.
    pub fn with_clock(mut self, clock: SearchClock) -> Self {
        self.clock = clock;
        self
    }

    /// For tests: persist and read the post-rebuild timestamp marker at a
    /// temporary file path instead of the live admin-only HKLM key.
    pub fn with_rebuild_marker(mut self, path: PathBuf) -> Self {
        self.rebuild_marker_path = Some(path);
        self
    }

    fn record_rebuild_timestamp(&self, when: DateTime<Utc>) {
        if let Ok(mut guard) = self.last_rebuilt_at.lock() {
            *guard = (*guard).max(Some(when));
        }
        if let Some(path) = &self.rebuild_marker_path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(path, when.to_rfc3339());
            return;
        }
        #[cfg(windows)]
        if !cfg!(test)
            && self
                .runner
                .registry_string_values(WINDOWS_SEARCH_KEY)
                .is_some()
            && let Ok(key) =
                crate::utils::acl::create_admin_only_key(crate::safety::reg_backup::MACHINE_KEY)
        {
            let _ = key.set_value(REBUILD_TIMESTAMP_VALUE, &when.to_rfc3339());
        }
    }

    fn read_persisted_rebuild_timestamp(&self) -> Option<DateTime<Utc>> {
        if let Some(path) = &self.rebuild_marker_path {
            let text = std::fs::read_to_string(path).ok()?;
            return DateTime::parse_from_rfc3339(text.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
        }
        #[cfg(windows)]
        if !cfg!(test)
            && self
                .runner
                .registry_string_values(WINDOWS_SEARCH_KEY)
                .is_some()
        {
            use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
            let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(
                    crate::safety::reg_backup::MACHINE_KEY,
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .ok()?;
            let text: String = key.get_value(REBUILD_TIMESTAMP_VALUE).ok()?;
            return DateTime::parse_from_rfc3339(text.trim())
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
        }
        None
    }

    fn probe_edb_created(&self) -> Option<DateTime<Utc>> {
        if let Some(probe) = &self.edb_created {
            return (probe)();
        }
        if cfg!(test) {
            return None;
        }
        let reg_values = self.runner.registry_string_values(WINDOWS_SEARCH_KEY)?;
        let data_dir = reg_values.ok().and_then(|vals| {
            vals.into_iter()
                .find(|v| v.name.eq_ignore_ascii_case("DataDirectory"))
                .map(|v| v.data)
        });
        windows_edb_created_at(&default_windows_search_app_dir(data_dir.as_deref()))
    }

    async fn resolve_post_rebuild_cutoff(&self, dbg: &DebugTrace) -> Option<DateTime<Utc>> {
        let in_memory = self.last_rebuilt_at.lock().ok().and_then(|g| *g);
        let persisted = self.read_persisted_rebuild_timestamp();
        let edb_created = self.probe_edb_created();

        let rebuild_query = wsearch_rebuild_query();
        let rebuild_args: Vec<&str> = rebuild_query.iter().map(String::as_str).collect();
        let rebuild_event = match read_events(
            dbg.run(
                &self.runner,
                "wevtutil.exe",
                &rebuild_args,
                Duration::from_secs(10),
            )
            .await,
        ) {
            Ok(events) => latest_wsearch_rebuild_event(&events),
            Err(_) => None,
        };

        [in_memory, persisted, edb_created, rebuild_event]
            .into_iter()
            .flatten()
            .max()
    }

    /// Synchronously restart `WSearch` (and any dependents we stopped) on error
    /// paths so a failed backup, write, or verification never leaves Windows
    /// Search stopped.
    async fn restart_after_error(&self, services: StartAgain) -> String {
        match services.start().await {
            Ok(not_running) if not_running.is_empty() => {
                "WSearch was started again cleanly.".to_string()
            }
            Ok(not_running) => {
                let list = not_running
                    .into_iter()
                    .map(|(svc, state)| format!("{svc} (state {state:?})"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "Could not restart these services: {list}. Start WSearch manually or restart Windows."
                )
            }
            Err(e) => format!(
                "Could not confirm that WSearch started again ({e}). Start WSearch manually or restart Windows."
            ),
        }
    }

    /// Back up `SetupCompletedSuccessfully` (or the `Windows Search` key if
    /// that value does not exist yet) into an HKLM-anchored `.reg` backup.
    async fn backup_search_setup_flag(&self) -> Result<(), String> {
        if !self.config.auto_backup_registry {
            return Ok(());
        }
        let manager = RegBackupManager::with_dir(self.backup_dir.clone());
        let existing =
            registry::query_value(&*self.runner, WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE).await?;
        let res = if existing.is_some() {
            manager
                .export_value_with(
                    &*self.runner,
                    WINDOWS_SEARCH_KEY,
                    SETUP_COMPLETED_VALUE,
                    "Before triggering Windows Search index rebuild",
                )
                .await
        } else {
            manager
                .export_key_with(
                    &*self.runner,
                    WINDOWS_SEARCH_KEY,
                    "Before triggering Windows Search index rebuild",
                )
                .await
        };
        res.map(|_| ()).map_err(|e| {
            format!(
                "the registry backup of '{WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE}' failed ({e})"
            )
        })
    }

    /// Trigger a clean Windows Search index rebuild:
    /// 1. Guard on `auto_restart_services` and verify `WSearch` is not disabled.
    /// 2. Stop `WSearch` (and running dependents) and verify stopped via `sc query`.
    /// 3. Create an HKLM-anchored registry backup (when `auto_backup_registry` is true).
    /// 4. Write `SetupCompletedSuccessfully = 0` (`REG_DWORD`) and read it back.
    /// 5. Start `WSearch` and verify running via `sc query` (and always restart on errors).
    async fn rebuild_search_index(
        &self,
        progress_tx: Option<&Sender<FixProgress>>,
    ) -> Result<String, String> {
        if !self.config.auto_restart_services {
            return Err(
                "Skipped: rebuilding the Windows Search index requires stopping and restarting WSearch. Turn on 'Restart services automatically' in the settings."
                    .to_string(),
            );
        }

        match service::start_type(&*self.runner, WSEARCH_SERVICE).await? {
            None => {
                return Err(
                    "Aborted: the Windows Search service (WSearch) is not installed on this system."
                        .to_string(),
                );
            }
            Some(SERVICE_DISABLED) => {
                return Err(
                    "Aborted: the Windows Search service (WSearch) is disabled. Re-enable WSearch first before rebuilding the search index."
                        .to_string(),
                );
            }
            Some(_) => {}
        }

        let tx_opt = progress_tx.cloned();
        send_fix_step(
            &tx_opt,
            SEARCH_INDEX_CORRUPT_ID,
            "Stopping WSearch and verifying stopped state...",
        )
        .await;

        let mut guard = StartAgain::new(self.runner.clone());
        if let Err(e) = guard.stop(WSEARCH_SERVICE).await {
            let restart_note = self.restart_after_error(guard).await;
            return Err(format!(
                "Aborted: {e}, so {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} was not modified. {restart_note}"
            ));
        }

        if self.config.auto_backup_registry {
            send_fix_step(
                &tx_opt,
                SEARCH_INDEX_CORRUPT_ID,
                "Backing up Windows Search SetupCompletedSuccessfully registry value...",
            )
            .await;
            if let Err(e) = self.backup_search_setup_flag().await {
                let restart_note = self.restart_after_error(guard).await;
                return Err(format!("Aborted: {e}. Nothing was changed. {restart_note}"));
            }
        }

        send_fix_step(
            &tx_opt,
            SEARCH_INDEX_CORRUPT_ID,
            "Setting SetupCompletedSuccessfully = 0 (REG_DWORD)...",
        )
        .await;
        let write_res = self
            .runner
            .run(
                "reg.exe",
                &[
                    "add",
                    WINDOWS_SEARCH_KEY,
                    "/v",
                    SETUP_COMPLETED_VALUE,
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "0",
                    "/f",
                ],
                Duration::from_secs(10),
            )
            .await;
        match write_res {
            Ok(out) if out.success => {}
            Ok(out) => {
                let restart_note = self.restart_after_error(guard).await;
                return Err(format!(
                    "Could not write {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} (exit code {:?}): {}. {restart_note}",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Err(e) => {
                let restart_note = self.restart_after_error(guard).await;
                return Err(format!(
                    "Could not write {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} ({e}). {restart_note}"
                ));
            }
        }

        // Read-back verification before starting WSearch again.
        match registry::query_value(&*self.runner, WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE).await
        {
            Ok(Some(val)) if val.number() == Some(0) => {}
            Ok(other) => {
                let restart_note = self.restart_after_error(guard).await;
                return Err(format!(
                    "Verification failed: {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} reads back as {} instead of 0. {restart_note}",
                    other.map_or_else(
                        || "missing".to_string(),
                        |v| format!("{} ({})", v.data, v.kind)
                    )
                ));
            }
            Err(e) => {
                let restart_note = self.restart_after_error(guard).await;
                return Err(format!(
                    "Verification failed: could not read back {WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} ({e}). {restart_note}"
                ));
            }
        }

        send_fix_step(
            &tx_opt,
            SEARCH_INDEX_CORRUPT_ID,
            "Starting WSearch and verifying running state...",
        )
        .await;
        let not_running = guard.start().await?;
        if !not_running.is_empty() {
            let list = not_running
                .into_iter()
                .map(|(svc, state)| format!("{svc} (state {state:?})"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "{WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} was set to 0, but the following service(s) did not start again: {list}. Start WSearch manually or restart Windows to begin re-indexing."
            ));
        }

        self.record_rebuild_timestamp((self.clock)());

        Ok(format!(
            "Triggered a clean Windows Search index rebuild ({WINDOWS_SEARCH_KEY}\\{SETUP_COMPLETED_VALUE} = 0 verified) and confirmed WSearch is running. Windows will rebuild Windows.edb in the background.{}",
            if self.config.auto_backup_registry {
                " The previous registry value was saved to the registry backups."
            } else {
                ""
            }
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

        send_progress(
            &progress_tx,
            self.id(),
            15,
            "Checking Windows Search service (WSearch) configuration...",
            Some("Querying WSearch start type via sc qc..."),
        )
        .await;

        match service::start_type(&*self.runner, WSEARCH_SERVICE).await {
            Ok(Some(SERVICE_DISABLED)) => {
                dbg.kv("wsearch_start_type", "4 (disabled; skipped)").await;
                send_progress(
                    &progress_tx,
                    self.id(),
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
                send_progress(
                    &progress_tx,
                    self.id(),
                    100,
                    "Windows Search service not installed — skipped",
                    None,
                )
                .await;
                return Ok(Vec::new());
            }
            Ok(Some(start)) => {
                dbg.kv("wsearch_start_type", start.to_string()).await;
            }
            Err(err) => {
                self.not_checked.push(WSEARCH_SERVICE_NOT_CHECKED);
                dbg.warn(format!("Could not read WSearch start type: {err}"))
                    .await;
                send_progress(
                    &progress_tx,
                    self.id(),
                    100,
                    "Windows Search Index not checked",
                    Some(&err),
                )
                .await;
                return Ok(Vec::new());
            }
        }

        // If SetupCompletedSuccessfully == 0, Windows Search is actively
        // rebuilding Windows.edb right now. Do not re-flag pre-rebuild errors
        // or interrupt the rebuild in progress.
        if let Ok(Some(val)) =
            registry::query_value(&*self.runner, WINDOWS_SEARCH_KEY, SETUP_COMPLETED_VALUE).await
        {
            if val.number() == Some(0) {
                dbg.kv(
                    "setup_completed_successfully",
                    "0 (index rebuild in progress; skipped)",
                )
                .await;
                send_progress(
                    &progress_tx,
                    self.id(),
                    100,
                    "Windows Search index rebuild is currently in progress — check skipped",
                    Some("SetupCompletedSuccessfully is 0; waiting for Windows Search to finish rebuilding."),
                )
                .await;
                return Ok(Vec::new());
            }
            dbg.kv("setup_completed_successfully", val.data).await;
        }

        let cutoff = self.resolve_post_rebuild_cutoff(&dbg).await;
        if let Some(ts) = cutoff {
            dbg.kv("post_rebuild_cutoff_utc", ts.to_rfc3339()).await;
        }

        send_progress(
            &progress_tx,
            self.id(),
            45,
            "Checking Application log for ESENT Windows.edb corruption...",
            Some("Querying ESENT Events 454, 467, 474, 490 via wevtutil XML..."),
        )
        .await;

        let esent_query = esent_corruption_query();
        let esent_args: Vec<&str> = esent_query.iter().map(String::as_str).collect();
        let esent_events = match read_events(
            dbg.run(
                &self.runner,
                "wevtutil.exe",
                &esent_args,
                Duration::from_secs(15),
            )
            .await,
        ) {
            Ok(events) => {
                let filtered =
                    filter_events_after_cutoff(filter_search_esent_events(&events), cutoff);
                dbg.kv("search_esent_corruption_events", filtered.len().to_string())
                    .await;
                filtered
            }
            Err(err) => {
                self.not_checked.push(ESENT_NOT_CHECKED);
                dbg.warn(format!("ESENT corruption query failed: {err}"))
                    .await;
                Vec::new()
            }
        };

        send_progress(
            &progress_tx,
            self.id(),
            75,
            "Checking Application log for recurring Windows Search Service errors...",
            Some("Querying Windows Search Service Level 1/2 errors via wevtutil XML..."),
        )
        .await;

        let svc_query = wsearch_errors_query();
        let svc_args: Vec<&str> = svc_query.iter().map(String::as_str).collect();
        let service_errors = match read_events(
            dbg.run(
                &self.runner,
                "wevtutil.exe",
                &svc_args,
                Duration::from_secs(15),
            )
            .await,
        ) {
            Ok(events) => {
                let filtered =
                    filter_events_after_cutoff(filter_wsearch_error_events(&events), cutoff);
                dbg.kv("wsearch_service_errors", filtered.len().to_string())
                    .await;
                filtered
            }
            Err(err) => {
                self.not_checked.push(WSEARCH_EVENTS_NOT_CHECKED);
                dbg.warn(format!("Windows Search Service error query failed: {err}"))
                    .await;
                Vec::new()
            }
        };

        let mut issues = Vec::new();
        if let Some(issue) = search_index_finding(
            self.id(),
            &esent_events,
            &service_errors,
            self.config.auto_backup_registry,
        ) {
            issues.push(issue);
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "Windows Search Index diagnostics complete",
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
            SEARCH_INDEX_CORRUPT_ID => self.rebuild_search_index(progress_tx.as_ref()).await,
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }
}

#[cfg(test)]
#[path = "search_index_tests.rs"]
mod tests;

#[cfg(test)]
mod post_rebuild_cutoff_tests {
    use super::*;
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::service::test_support::{enumdepend_none, sc_qc_output, sc_query_output};
    use crate::utils::test_tmp::TempDir;

    fn esent_xml(event_id: u32, time: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
             <System><Provider Name='ESENT'/><EventID Qualifiers='0'>{event_id}</EventID><Level>2</Level>\
             <TimeCreated SystemTime='{time}'/></System>\
             <EventData><Data>SearchIndexer (4012,G,0)</Data><Data>Windows</Data>\
             <Data>C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb</Data><Data>-1206</Data></EventData>\
             </Event>"
        )
    }

    fn wsearch_xml(event_id: u32, level: u8, time: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
             <System><Provider Name='Microsoft-Windows-Search' Guid='{{CA4E628D-8567-4896-AB6B-835B221F373F}}' EventSourceName='Windows Search Service'/>\
             <EventID>{event_id}</EventID><Level>{level}</Level>\
             <TimeCreated SystemTime='{time}'/></System>\
             <EventData><Data Name='ExtraInfo'>Index event</Data></EventData>\
             </Event>"
        )
    }

    fn setup_reg(value: u32) -> String {
        format!(
            "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Search\r\n    SetupCompletedSuccessfully    REG_DWORD    0x{value:x}\r\n"
        )
    }

    fn parse_utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[tokio::test]
    async fn scan_skips_reporting_when_rebuild_is_actively_in_progress() {
        let mock = Arc::new(MockCommandRunner::new());
        mock.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(0)),
        );
        // Even if old corruption events exist in the log, SetupCompletedSuccessfully == 0
        // means Windows Search is rebuilding right now and must not be flagged.
        mock.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(esent_xml(467, "2026-10-14T11:00:00.000Z")),
        );

        let module = SearchIndexModule::with_runner(ModuleConfig::default(), mock.clone());
        let issues = module.scan(None).await.expect("scan succeeds");
        assert!(issues.is_empty(), "must not flag while rebuild in progress");
        assert!(module.not_checked().is_empty());
        assert!(
            !mock.executed().iter().any(|c| c.contains("wevtutil")),
            "should short-circuit before querying event logs while rebuilding"
        );
    }

    #[tokio::test]
    async fn scan_ignores_pre_rebuild_events_after_cutoff_and_detects_new_post_rebuild_events() {
        // 1. Pre-rebuild ESENT & WSearch errors older than Windows.edb creation
        //    time are ignored -> healthy scan (no recurring false positive).
        let mock_old = Arc::new(MockCommandRunner::new());
        mock_old.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock_old.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(1)),
        );
        mock_old.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(esent_xml(467, "2026-10-14T10:00:00.000Z")),
        );
        mock_old.add_response("EventID=1008 or EventID=1009", CmdOutput::ok(""));
        mock_old.add_response(
            "(Level=1 or Level=2)",
            CmdOutput::ok(format!(
                "{}{}{}",
                wsearch_xml(3036, 2, "2026-10-14T08:00:00.000Z"),
                wsearch_xml(7010, 2, "2026-10-14T09:00:00.000Z"),
                wsearch_xml(7042, 1, "2026-10-14T11:00:00.000Z"),
            )),
        );

        let cutoff = parse_utc("2026-10-14T12:00:00.000Z");
        let module_old = SearchIndexModule::with_runner(ModuleConfig::default(), mock_old)
            .with_edb_created(Arc::new(move || Some(cutoff)));
        let issues_old = module_old.scan(None).await.expect("scan succeeds");
        assert!(
            issues_old.is_empty(),
            "pre-rebuild events <= cutoff must be ignored: {issues_old:?}"
        );

        // 2. A genuinely NEW post-rebuild ESENT event (> cutoff) IS still detected!
        let mock_new = Arc::new(MockCommandRunner::new());
        mock_new.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock_new.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(1)),
        );
        mock_new.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(format!(
                "{}{}",
                esent_xml(467, "2026-10-14T10:00:00.000Z"),
                esent_xml(474, "2026-10-14T14:30:00.000Z"),
            )),
        );
        mock_new.add_response("EventID=1008 or EventID=1009", CmdOutput::ok(""));
        mock_new.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

        let module_new = SearchIndexModule::with_runner(ModuleConfig::default(), mock_new)
            .with_edb_created(Arc::new(move || Some(cutoff)));
        let issues_new = module_new.scan(None).await.expect("scan succeeds");
        assert_eq!(issues_new.len(), 1);
        assert_eq!(issues_new[0].id, SEARCH_INDEX_CORRUPT_ID);
        assert_eq!(issues_new[0].severity, Severity::Critical);
        assert!(
            issues_new[0].title.contains("1 ESENT event(s)"),
            "only the 1 post-rebuild ESENT event should count: {}",
            issues_new[0].title
        );
    }

    #[tokio::test]
    async fn rebuild_persists_cutoff_marker_and_wsearch_1008_event_also_establishes_cutoff() {
        let dir = TempDir::new("search_index_cutoff_marker");
        let marker = dir.join("rebuilt_at.txt");
        let rebuilt_time = parse_utc("2026-10-14T12:00:00.000Z");

        // Run fix() to trigger rebuild and persist the cutoff marker.
        let mock_fix = Arc::new(MockCommandRunner::new());
        mock_fix.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock_fix.add_response("enumdepend WSearch", CmdOutput::ok(enumdepend_none()));
        mock_fix.add_response("net.exe stop WSearch", CmdOutput::ok(""));
        mock_fix.add_response("net.exe start WSearch", CmdOutput::ok(""));
        mock_fix.add_sequence(
            "sc.exe query WSearch",
            [
                Ok(CmdOutput::ok(sc_query_output("WSearch", 1))),
                Ok(CmdOutput::ok(sc_query_output("WSearch", 4))),
            ],
        );
        mock_fix.add_response("reg.exe add", CmdOutput::ok(""));
        mock_fix.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(0)),
        );

        let cfg = ModuleConfig {
            auto_backup_registry: false,
            ..ModuleConfig::default()
        };
        let module_fix = SearchIndexModule::with_runner(cfg.clone(), mock_fix)
            .with_clock(Arc::new(move || rebuilt_time))
            .with_rebuild_marker(marker.clone());
        module_fix.fix(SEARCH_INDEX_CORRUPT_ID, None).await.unwrap();
        assert!(marker.exists(), "rebuild timestamp marker must be written");

        // A brand-new SearchIndexModule instance reading the persisted marker
        // ignores pre-rebuild ESENT errors even after SetupCompletedSuccessfully = 1.
        let mock_rescan = Arc::new(MockCommandRunner::new());
        mock_rescan.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock_rescan.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(1)),
        );
        mock_rescan.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(esent_xml(467, "2026-10-14T11:59:59.000Z")),
        );
        mock_rescan.add_response("EventID=1008 or EventID=1009", CmdOutput::ok(""));
        mock_rescan.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

        let module_rescan =
            SearchIndexModule::with_runner(cfg.clone(), mock_rescan).with_rebuild_marker(marker);
        assert!(
            module_rescan.scan(None).await.unwrap().is_empty(),
            "persisted rebuild marker must suppress pre-rebuild events across module instances"
        );

        // Windows Search Event 1008 (index recreated externally via Control Panel)
        // also suppresses earlier corruption events without any WinMedic marker.
        let mock_evt_rebuild = Arc::new(MockCommandRunner::new());
        mock_evt_rebuild.add_response(
            "sc.exe qc WSearch",
            CmdOutput::ok(sc_qc_output("WSearch", 2)),
        );
        mock_evt_rebuild.add_response(
            "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Windows Search /v SetupCompletedSuccessfully",
            CmdOutput::ok(setup_reg(1)),
        );
        mock_evt_rebuild.add_response(
            "Provider[@Name='ESENT']",
            CmdOutput::ok(esent_xml(467, "2026-10-14T10:00:00.000Z")),
        );
        mock_evt_rebuild.add_response(
            "EventID=1008 or EventID=1009",
            CmdOutput::ok(wsearch_xml(1008, 4, "2026-10-14T13:00:00.000Z")),
        );
        mock_evt_rebuild.add_response("(Level=1 or Level=2)", CmdOutput::ok(""));

        let module_evt = SearchIndexModule::with_runner(cfg, mock_evt_rebuild);
        assert!(
            module_evt.scan(None).await.unwrap().is_empty(),
            "Event 1008 index rebuild timestamp must filter out earlier ESENT errors"
        );
    }
}
