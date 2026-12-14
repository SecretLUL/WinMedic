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
use crate::utils::event_xml::{EventRecord, event_query, read_events};
use crate::utils::registry;
use crate::utils::service::{self, SERVICE_DISABLED, StartAgain};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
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
        }
    }

    /// For tests: redirect registry backups and anchors to a temporary folder.
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = dir;
        self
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
                let filtered = filter_search_esent_events(&events);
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
                let filtered = filter_wsearch_error_events(&events);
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
