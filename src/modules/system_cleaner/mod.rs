pub mod driver_store;
mod paths;
pub(crate) mod safe_fs;
mod sweep;
pub mod windows_old;
mod winsxs;

#[cfg(test)]
pub(crate) mod tests;

pub use crate::utils::fs_stats::{DirStats, format_bytes};
pub use paths::{
    CleanerPaths, WinSxSCachePolicy, discover_browser_cache_dirs,
    discover_delivery_optimization_dirs, discover_recycle_bin_dirs, discover_setup_log_dirs,
    discover_shader_and_cert_dirs, discover_system_temp_dirs, discover_wer_and_dump_dirs,
    get_app_data, get_local_app_data, get_program_data, get_system_root, get_user_profile,
};
pub use sweep::{
    CleanStats, TEMP_FILE_MIN_AGE, clean_log_dir_files, clean_path_contents,
    clean_recycle_bin_contents, clean_temp_dir, cleanup_result, scan_log_dir_files,
    scan_path_recursive, scan_recycle_bin_contents, scan_temp_dir, sweep_blocking, worth_reporting,
};
pub use winsxs::{
    CachedWinSxSAnalysis, ComponentStoreState, WINSXS_ANALYSIS_CACHE_FILE,
    WINSXS_ANALYSIS_SECONDS_FILE, WINSXS_CACHE_MAX_AGE, WINSXS_PACKAGES_LEFT_FILE, WinSxSAnalysis,
    parse_winsxs_analysis, read_live_component_store_state,
};

use crate::engine::issue::{Issue, RepairPace, RiskScore, Severity};
use crate::modules::{
    DISM_DONE_RESTART_PENDING, DiagnosticModule, FixProgress, ModuleConfig, ModuleProgress,
    Repaired, SERVICING_TIMEOUT, console_lines, dism_finished, dism_restart_note, send_fix_step,
    send_progress,
};
use crate::utils::cmd::{CommandRunner, SystemCommandRunner};
use crate::utils::debug_log::DebugTrace;
use crate::utils::fs_stats::{measure_dirs, reached_without_link};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;
use winsxs::{
    ANALYSIS_EXPECTED_DEFAULT, ANALYSIS_STARTS_AT, DISM_ANALYZE_ARGS, DISM_ANALYZE_TIMEOUT,
    DISM_CLEANUP_ARGS, DISM_VERIFY_TIMEOUT, WINSXS_UNPARSEABLE_NOT_CHECKED, analysis_percent,
    minutes_and_seconds, store_not_checked,
};

type StoreStateProbe = Arc<dyn Fn() -> Option<ComponentStoreState> + Send + Sync>;
type UnixClock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct SystemCleanerModule {
    config: ModuleConfig,
    runner: Arc<dyn CommandRunner>,
    paths: CleanerPaths,
    /// The reclaimable packages the last scan counted, and when: the WinSxS
    /// repair's "before". See [`SCAN_COUNT_MAX_AGE`].
    scan_count: Mutex<Option<(u32, Instant)>>,
    scan_count_max_age: Duration,
    /// How often the bar moves while the analysis runs.
    analysis_tick: Duration,
    /// [`DISM_ANALYZE_TIMEOUT`], or a test's own limit.
    analysis_timeout: Duration,
    /// [`DISM_VERIFY_TIMEOUT`], or a test's own limit for package recounting
    /// during a repair.
    verify_timeout: Duration,
    /// Test seam overriding the live CBS registry probe for WinSxS caching.
    store_probe: Option<StoreStateProbe>,
    /// Maximum age for reusing a cached WinSxS analysis ([`WINSXS_CACHE_MAX_AGE`]).
    cache_max_age: Duration,
    /// Test seam overriding `Utc::now().timestamp()` for cache TTL checks.
    clock: Option<UnixClock>,
    /// What the last scan left unchecked, see [`DiagnosticModule::not_checked`].
    not_checked: crate::modules::Unchecked,
}

/// How long the WinSxS repair takes the scan's count of reclaimable packages
/// for its own "before".
const SCAN_COUNT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

impl SystemCleanerModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner_and_paths(
            config,
            Arc::new(SystemCommandRunner::new()),
            CleanerPaths::from_env(),
        )
    }

    /// Build a module with a custom command runner and [`CleanerPaths::inert`]
    /// so tests never scan or touch host directories by accident.
    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_runner_and_paths(config, runner, CleanerPaths::inert())
    }

    /// Build a module rooted at explicit paths instead of the live system.
    pub fn with_runner_and_paths(
        config: ModuleConfig,
        runner: Arc<dyn CommandRunner>,
        paths: CleanerPaths,
    ) -> Self {
        Self {
            config,
            runner,
            paths,
            scan_count: Mutex::new(None),
            scan_count_max_age: SCAN_COUNT_MAX_AGE,
            analysis_tick: Duration::from_secs(1),
            analysis_timeout: DISM_ANALYZE_TIMEOUT,
            verify_timeout: DISM_VERIFY_TIMEOUT,
            store_probe: None,
            cache_max_age: WINSXS_CACHE_MAX_AGE,
            clock: None,
            not_checked: Default::default(),
        }
    }

    /// For tests: inject a synthetic CBS store-state probe for the short-term
    /// WinSxS analysis cache without touching the host machine's registry.
    pub fn with_store_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn() -> Option<ComponentStoreState> + Send + Sync + 'static,
    {
        self.store_probe = Some(Arc::new(probe));
        self
    }

    /// For tests: override the short-term WinSxS cache TTL.
    pub fn with_cache_max_age(mut self, max_age: Duration) -> Self {
        self.cache_max_age = max_age;
        self
    }

    /// For tests: override the UTC Unix clock used for cache age comparisons.
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        self.clock = Some(Arc::new(clock));
        self
    }

    fn probe_component_store(&self) -> Option<ComponentStoreState> {
        if let Some(probe) = &self.store_probe {
            probe()
        } else if self.paths.winsxs_cache == WinSxSCachePolicy::LiveRegistry {
            read_live_component_store_state()
        } else {
            None
        }
    }

    fn now_unix(&self) -> i64 {
        self.clock
            .as_ref()
            .map_or_else(|| chrono::Utc::now().timestamp(), |clock| clock())
    }

    /// For tests: how long the scan's count of reclaimable packages stands
    /// in for the repair's own.
    pub fn with_scan_count_max_age(mut self, max_age: Duration) -> Self {
        self.scan_count_max_age = max_age;
        self
    }

    /// For tests: how long the scan gives the analysis. A real DISM runs
    /// into a short limit on purpose (#339); nothing else can make it late.
    pub fn with_analysis_timeout(mut self, limit: Duration) -> Self {
        self.analysis_timeout = limit;
        self
    }

    /// For tests: how long the repair gives a WinSxS package recount.
    pub fn with_verify_timeout(mut self, limit: Duration) -> Self {
        self.verify_timeout = limit;
        self
    }

    /// For tests: how often the bar moves while the analysis runs.
    pub fn with_analysis_tick(mut self, tick: Duration) -> Self {
        self.analysis_tick = tick;
        self
    }

    /// The scan's count of reclaimable packages, once and only while it is
    /// young enough. A repair that used it leaves none: the cleanup changes
    /// the store.
    fn take_scan_count(&self) -> Option<u32> {
        let (count, at) = self.scan_count.lock().ok()?.take()?;
        (at.elapsed() <= self.scan_count_max_age).then_some(count)
    }

    /// Configured minimum reclaimable size in bytes for temp, cache, log, WER,
    /// WUDO, shader, and Recycle Bin findings (unified with `StorageModule`).
    fn cleanup_threshold_bytes(&self) -> u64 {
        self.config
            .temp_clean_threshold_mb
            .saturating_mul(1024 * 1024)
    }

    /// Measure `dirs` on a blocking thread and return the combined totals.
    async fn scan_dirs(dirs: Vec<PathBuf>) -> DirStats {
        measure_dirs(dirs, scan_path_recursive).await
    }

    /// Like [`Self::scan_dirs`], but counting only log/diagnostic archive files.
    async fn scan_log_dirs(dirs: Vec<PathBuf>) -> DirStats {
        measure_dirs(dirs, scan_log_dir_files).await
    }

    /// Delete the contents of `dirs` on a blocking thread, reporting each one.
    async fn clean_dirs_reporting<F>(dirs: Vec<PathBuf>, sweep: F, dbg: &DebugTrace) -> CleanStats
    where
        F: Fn(&Path) -> CleanStats + Send + Copy + 'static,
    {
        if !dbg.is_enabled() {
            return sweep_blocking(move || {
                let mut total = CleanStats::default();
                for dir in &dirs {
                    let stats = sweep(dir);
                    total.freed_bytes += stats.freed_bytes;
                    total.deleted_files += stats.deleted_files;
                    total.skipped_locked += stats.skipped_locked;
                    total.locked_bytes += stats.locked_bytes;
                }
                total
            })
            .await
            .unwrap_or_default();
        }

        let mut total = CleanStats::default();
        for dir in dirs {
            dbg.path("sweeping", &dir).await;
            if !reached_without_link(&dir) {
                dbg.warn("  -> left alone: the path is a link or lies behind one")
                    .await;
                continue;
            }
            if !dir.exists() {
                dbg.data("  -> nothing to do, the path does not exist on this machine")
                    .await;
                continue;
            }
            let target = dir.clone();
            let stats = sweep_blocking(move || sweep(&target))
                .await
                .unwrap_or_default();
            dbg.data(format!(
                "  -> {} deleted, {} freed, {} locked ({} held)",
                stats.deleted_files,
                format_bytes(stats.freed_bytes),
                stats.skipped_locked,
                format_bytes(stats.locked_bytes)
            ))
            .await;
            if stats.skipped_locked > 0 {
                for path in remaining_entries(&dir, 6) {
                    dbg.warn(format!("locked: {}", path)).await;
                }
                if stats.deleted_files == 0 {
                    dbg.hint(if stats.locked_bytes == 0 {
                        "every candidate in this directory is held open by a running process, but all of them are empty - there is no space to reclaim here"
                    } else {
                        "every candidate in this directory is held open by a running process"
                    })
                    .await;
                }
            }
            total.freed_bytes += stats.freed_bytes;
            total.deleted_files += stats.deleted_files;
            total.skipped_locked += stats.skipped_locked;
            total.locked_bytes += stats.locked_bytes;
        }
        total
    }

    /// Run `DISM /AnalyzeComponentStore` during a repair and return the parsed
    /// analysis together with DISM's exit code, or `None` when DISM failed,
    /// timed out, or produced unparseable output.
    ///
    /// Streamed and announced as its own repair sub-step so DISM's progress
    /// bar reaches the window instead of leaving the repair frozen at 100%
    /// after `StartComponentCleanup`.
    async fn analyze_component_store_for_repair(
        &self,
        issue_id: &str,
        progress_tx: &Option<Sender<FixProgress>>,
        dbg: &DebugTrace,
        step: &str,
    ) -> Option<(WinSxSAnalysis, Option<i32>)> {
        send_fix_step(progress_tx, issue_id, step).await;
        let out = dbg
            .run_streaming(
                &self.runner,
                "dism.exe",
                DISM_ANALYZE_ARGS,
                console_lines(issue_id, progress_tx.as_ref()),
                self.verify_timeout,
            )
            .await
            .ok()
            .filter(dism_finished)?;
        let analysis = parse_winsxs_analysis(&out.stdout);
        analysis.parsed_reclaimable_packages?;
        Some((analysis, out.exit_code))
    }

    /// Turn a parsed [`WinSxSAnalysis`] (either freshly returned by DISM or
    /// reused from the short-term cache) into scan state and findings.
    async fn apply_winsxs_analysis(
        &self,
        analysis: &WinSxSAnalysis,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        match analysis.parsed_reclaimable_packages {
            None => {
                self.not_checked.push(WINSXS_UNPARSEABLE_NOT_CHECKED);
                send_progress(
                    progress_tx,
                    self.id(),
                    99,
                    "Component store not checked",
                    Some(WINSXS_UNPARSEABLE_NOT_CHECKED),
                )
                .await;
            }
            Some(found) => {
                if let Ok(mut scan_count) = self.scan_count.lock() {
                    *scan_count = Some((found, Instant::now()));
                }
                let left_by_last_cleanup = self.paths.packages_left_by_last_cleanup();
                if left_by_last_cleanup.is_some_and(|left| left != found) {
                    self.paths.remember_packages_left(None);
                }
                if found > 0 && left_by_last_cleanup == Some(found) {
                    send_progress(
                        progress_tx,
                        self.id(),
                        99,
                        "Component store cleanup has nothing to reclaim",
                        Some(&format!(
                            "DISM reports {found} reclaimable packages, as many as the last StartComponentCleanup left: it does not remove them. No finding raised until DISM reports a different number."
                        )),
                    )
                    .await;
                } else if found > 0 {
                    let title = format!(
                        "WinSxS component store cleanup recommended ({} reclaimable packages)",
                        found
                    );

                    let mut details = Vec::new();
                    if let Some(size) = &analysis.reported_size {
                        details.push(format!("Explorer size: {}", size));
                    }
                    if let Some(backups) = &analysis.backups_size {
                        details.push(format!("Backups: {}", backups));
                    }
                    if let Some(cache) = &analysis.cache_size {
                        details.push(format!("Cache & temp: {}", cache));
                    }
                    details.push(format!("Reclaimable packages: {}", found));
                    let details_str = details.join(" | ");

                    issues.push(
                        Issue::new(
                            "sys_clean_winsxs",
                            self.id(),
                            title,
                            "System & Cache Cleaner",
                            Severity::Warning,
                            RiskScore::Medium,
                            "The Windows component store (WinSxS) holds superseded update packages and backup data that can safely be reclaimed.",
                            details_str,
                            "Clean the WinSxS component store via DISM (dism.exe /Online /Cleanup-Image /StartComponentCleanup)",
                            vec![
                                "Run dism.exe /Online /Cleanup-Image /StartComponentCleanup (may take several minutes)".to_string(),
                                "Count the reclaimable packages again (dism.exe /Online /Cleanup-Image /AnalyzeComponentStore) and remember how many the cleanup left".to_string(),
                            ],
                        )
                        .with_pace(RepairPace::Minutes)
                        .with_frees_unmeasured(true)
                        .with_deletes_files(true),
                    );
                } else if analysis.cleanup_recommended {
                    send_progress(
                        progress_tx,
                        self.id(),
                        99,
                        "Component store cleanup has nothing to reclaim",
                        Some(&format!(
                            "DISM recommends a component store cleanup but reports 0 reclaimable packages{}. StartComponentCleanup has nothing to remove; that size sits in backups and disabled features, which only '/ResetBase' reclaims - at the price of no longer being able to uninstall any installed update. No finding raised.",
                            analysis
                                .backups_size
                                .as_ref()
                                .map(|b| format!(" ({} in backups and disabled features)", b))
                                .unwrap_or_default()
                        )),
                    )
                    .await;
                }
            }
        }
    }

    /// The WinSxS repair: StartComponentCleanup, with the reclaimable packages
    /// counted before and after it. "Before" is the scan's count while that
    /// is fresh (see [`SCAN_COUNT_MAX_AGE`]).
    async fn clean_component_store(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        self.clean_component_store_cancellable(issue_id, progress_tx, CancellationToken::new())
            .await
            .unwrap_or_else(|| Err("Cancelled by the user.".to_string()))
    }

    /// Cancellable [`Self::clean_component_store`]: cancelling before or during
    /// `StartComponentCleanup` cancels the repair (`None`), while cancelling
    /// during the post-cleanup recount stops DISM and keeps the finished
    /// cleanup (`Some(Ok(...))`).
    async fn clean_component_store_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: CancellationToken,
    ) -> Option<Result<Repaired, String>> {
        let dbg = DebugTrace::fix(issue_id, progress_tx.clone(), self.config.verbose_logging);
        dbg.section("WinSxS component store cleanup").await;
        dbg.hint("DISM refuses to touch the component store without Administrator rights")
            .await;
        let before = match self.take_scan_count() {
            Some(count) => {
                dbg.data(format!(
                    "The scan counted {count} reclaimable package(s); not counted again"
                ))
                .await;
                Some(count)
            }
            None => {
                let count = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return None,
                    res = self.analyze_component_store_for_repair(
                        issue_id,
                        &progress_tx,
                        &dbg,
                        "Counting reclaimable WinSxS packages (DISM)...",
                    ) => res.and_then(|(analysis, _)| analysis.parsed_reclaimable_packages),
                };
                send_fix_step(
                    &progress_tx,
                    issue_id,
                    "Cleaning the WinSxS component store (DISM)...",
                )
                .await;
                count
            }
        };
        // Streamed for its progress bar: the cleanup takes minutes.
        let out = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            res = dbg.run_streaming(
                &self.runner,
                "dism.exe",
                DISM_CLEANUP_ARGS,
                console_lines(issue_id, progress_tx.as_ref()),
                SERVICING_TIMEOUT,
            ) => match res {
                Ok(out) => out,
                Err(err) => return Some(Err(err)),
            },
        };
        if dism_finished(&out) {
            // The cleanup modified the store: drop any pre-cleanup analysis
            // cache immediately so a cancelled/timed-out verification never
            // leaves stale scan numbers behind.
            self.paths.clear_winsxs_analysis_cache();
            let cleanup_restart_pending = out.exit_code == Some(DISM_DONE_RESTART_PENDING);
            let restart = dism_restart_note(&out);
            let verified = tokio::select! {
                biased;
                _ = cancel.cancelled() => None,
                res = self.analyze_component_store_for_repair(
                    issue_id,
                    &progress_tx,
                    &dbg,
                    "Verifying WinSxS component store after cleanup (DISM)...",
                ) => Some(res),
            };
            let Some(verified) = verified else {
                if cleanup_restart_pending {
                    self.paths.remember_packages_left(None);
                }
                return Some(Ok(Repaired::Changed(format!(
                    "WinSxS component store cleaned successfully (StartComponentCleanup finished). Package verification was skipped after cancellation.{restart}"
                ))));
            };
            let left = verified
                .as_ref()
                .and_then(|(analysis, _)| analysis.parsed_reclaimable_packages);
            let verify_restart_pending = verified
                .as_ref()
                .is_some_and(|(_, exit)| *exit == Some(DISM_DONE_RESTART_PENDING));
            let restart_pending = cleanup_restart_pending || verify_restart_pending;
            if restart_pending {
                // Pending reboot work means the reported package count is not
                // final; clear any remembered suppression and skip caching so
                // the post-reboot state is re-checked on the next scan.
                self.paths.remember_packages_left(None);
            } else if let Some((analysis, _)) = verified
                && let Some(left) = analysis.parsed_reclaimable_packages
            {
                self.paths
                    .remember_packages_left(Some(left).filter(|&n| n > 0));
                if let Some(state) = self
                    .probe_component_store()
                    .filter(ComponentStoreState::is_cacheable)
                {
                    self.paths
                        .save_winsxs_analysis_cache(&CachedWinSxSAnalysis::new(
                            self.now_unix(),
                            state,
                            analysis,
                        ));
                }
            }
            Some(Ok(match (before, left) {
                // A failed, timed-out or unparseable verification must never turn a
                // finished cleanup into a failed repair, nor claim 0 packages.
                (_, None) => Repaired::Changed(format!(
                    "WinSxS component store cleaned successfully (StartComponentCleanup finished).{restart}"
                )),
                (_, Some(0)) => Repaired::Changed(format!(
                    "WinSxS component store cleaned successfully (StartComponentCleanup finished). The store now reports 0 reclaimable packages.{restart}"
                )),
                (_, Some(left)) if cleanup_restart_pending => Repaired::Changed(format!(
                    "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s) while a restart is pending.{restart}"
                )),
                (Some(before), Some(left)) if left >= before => {
                    if verify_restart_pending {
                        Repaired::NothingToRemove(format!(
                            "DISM still reports {left} reclaimable package(s) after StartComponentCleanup while a restart is pending.{restart}"
                        ))
                    } else {
                        Repaired::NothingToRemove(format!(
                            "DISM still reports {left} reclaimable package(s) after StartComponentCleanup, which leaves them in place (for example a checkpoint cumulative update that later updates are built on). This finding comes back only when DISM reports a different number.{restart}"
                        ))
                    }
                }
                (_, Some(left)) => {
                    if verify_restart_pending {
                        Repaired::Changed(format!(
                            "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s) while a restart is pending.{restart}"
                        ))
                    } else {
                        Repaired::Changed(format!(
                            "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s), which the cleanup leaves in place; this is raised again only when DISM reports a different number.{restart}"
                        ))
                    }
                }
            }))
        } else {
            let err = if out.stderr.trim().is_empty() {
                out.stdout
            } else {
                out.stderr
            };
            Some(Err(format!(
                "DISM error during StartComponentCleanup: {}",
                err
            )))
        }
    }
}

#[async_trait::async_trait]
impl DiagnosticModule for SystemCleanerModule {
    fn id(&self) -> &'static str {
        "system_cleaner"
    }

    fn name(&self) -> &'static str {
        "System & Cache Cleaner"
    }

    fn description(&self) -> &'static str {
        "Cleans WinSxS, Delivery Optimization, browser caches, setup logs, shader caches and temporary system data."
    }

    fn icon(&self) -> &'static str {
        "[CLR]"
    }

    /// As much as twelve other checks: they are through in seconds, the
    /// component store analysis takes minutes.
    fn scan_weight(&self) -> u32 {
        12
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

        if self.config.verbose_logging {
            send_progress(
                &progress_tx,
                self.id(),
                0,
                "Starting system cleaner sweep...",
                Some("[DEBUG] Initialising cleaner cache targets and path scanners..."),
            )
            .await;
        }

        let threshold_bytes = self.cleanup_threshold_bytes();

        // 1. Delivery Optimization (WUDO) Cache
        send_progress(
            &progress_tx,
            self.id(),
            2,
            "Checking the Delivery Optimization (WUDO) cache...",
            Some("Scanning the WUDO cache directories..."),
        )
        .await;

        let sys_root = self.paths.sys_root.clone();
        let wudo_dirs = discover_delivery_optimization_dirs(&sys_root);
        let wudo_stats = Self::scan_dirs(wudo_dirs).await;

        if worth_reporting(wudo_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_delivery_optimization",
                    self.id(),
                    format!(
                        "Delivery Optimization (WUDO) cache ({}, {} files)",
                        format_bytes(wudo_stats.bytes),
                        wudo_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "Windows Update Delivery Optimization (WUDO) stores downloaded update fragments for peer-to-peer distribution on the local network.",
                    format!(
                        "WUDO cache size: {} across {} files",
                        format_bytes(wudo_stats.bytes),
                        wudo_stats.files
                    ),
                    "Run the Delivery Optimization cleanup cmdlet and sweep any remaining cache files",
                    vec![
                        "Run PowerShell Delete-DeliveryOptimizationCache -Force".to_string(),
                        "Empty the Delivery Optimization cache directories".to_string(),
                    ],
                )
                .with_reclaimable_bytes(wudo_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 2. Browser Caches
        send_progress(
            &progress_tx,
            self.id(),
            3,
            "Checking browser caches (Chrome, Edge, Brave, Opera, Firefox)...",
            Some("Scanning the installed Chromium and Firefox profiles..."),
        )
        .await;

        let local_app_data = self.paths.local_app_data.clone();
        let app_data = self.paths.app_data.clone();
        let browser_dirs = discover_browser_cache_dirs(&local_app_data, &app_data);
        let browser_stats = Self::scan_dirs(browser_dirs).await;

        if worth_reporting(browser_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_browser_cache",
                    self.id(),
                    format!(
                        "Browser caches (Chrome, Edge, Brave, Opera, Firefox) ({}, {} files)",
                        format_bytes(browser_stats.bytes),
                        browser_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "Browsers keep HTTP and script caches for faster load times. These caches can grow to several gigabytes. Chrome, Edge, Brave, every installed Opera flavour and Firefox are covered, across all of their profiles.",
                    format!(
                        "Total browser cache size: {} across {} files in the detected profiles",
                        format_bytes(browser_stats.bytes),
                        browser_stats.files
                    ),
                    "Clean browser caches (files held by active browser sessions are safely skipped)",
                    vec![
                        "Empty the Chrome / Edge / Brave / Opera / Firefox cache directories"
                            .to_string(),
                    ],
                )
                .with_reclaimable_bytes(browser_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 3. Windows Setup & System Logs
        send_progress(
            &progress_tx,
            self.id(),
            4,
            "Checking Windows setup & system logs...",
            Some("Scanning the Panther, CBS, DISM and MoSetup logs..."),
        )
        .await;

        let setup_log_dirs = discover_setup_log_dirs(&sys_root);
        let setup_log_stats = Self::scan_log_dirs(setup_log_dirs).await;

        if worth_reporting(setup_log_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_setup_logs",
                    self.id(),
                    format!(
                        "Windows setup & system logs ({}, {} files)",
                        format_bytes(setup_log_stats.bytes),
                        setup_log_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "Windows setup (Panther/MoSetup), CBS and DISM servicing logs accumulate historical diagnostic reports.",
                    format!(
                        "Setup and system logs: {} across {} files",
                        format_bytes(setup_log_stats.bytes),
                        setup_log_stats.files
                    ),
                    "Remove old setup, CBS and DISM logs (CBS.log and the CbsPersist logs, which System Integrity reads, are kept)",
                    vec!["Clean the Panther, CBS, DISM and MoSetup log directories, keeping CBS.log and CbsPersist_*.log".to_string()],
                )
                .with_reclaimable_bytes(setup_log_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 4. Error Reporting & Crash Dumps
        send_progress(
            &progress_tx,
            self.id(),
            5,
            "Checking Windows error reports & crash dumps...",
            Some("Scanning the WER archives and CrashDumps..."),
        )
        .await;

        let prog_data = self.paths.prog_data.clone();
        let wer_dirs = discover_wer_and_dump_dirs(&local_app_data, &prog_data);
        let wer_stats = Self::scan_dirs(wer_dirs).await;

        if worth_reporting(wer_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_error_reporting",
                    self.id(),
                    format!(
                        "Windows error reports & crash dumps ({}, {} files)",
                        format_bytes(wer_stats.bytes),
                        wer_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "Windows Error Reporting (WER) and minidumps/CrashDumps store crash reports and memory images.",
                    format!(
                        "Error reports & crash dumps: {} across {} files",
                        format_bytes(wer_stats.bytes),
                        wer_stats.files
                    ),
                    "Delete stored crash dumps and WER report archives",
                    vec![
                        "Empty WER ReportArchive, ReportQueue and %LOCALAPPDATA%\\CrashDumps"
                            .to_string(),
                    ],
                )
                .with_reclaimable_bytes(wer_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 5. DirectX Shader & Certificate Caches
        send_progress(
            &progress_tx,
            self.id(),
            6,
            "Checking DirectX shader & certificate caches...",
            Some("Scanning D3DSCache, DirectX ShaderCache and CryptnetUrlCache..."),
        )
        .await;

        let user_profile = self.paths.user_profile.clone();
        let shader_dirs = discover_shader_and_cert_dirs(&local_app_data, &user_profile);
        let shader_stats = Self::scan_dirs(shader_dirs).await;

        if worth_reporting(shader_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_shader_certs",
                    self.id(),
                    format!(
                        "DirectX shader & certificate caches ({}, {} files)",
                        format_bytes(shader_stats.bytes),
                        shader_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "DirectX shader caches and CryptnetUrlCache (CRL/OCSP certificate validation) store compiled shader bytecode and certificate metadata.",
                    format!(
                        "Shader & certificate caches: {} across {} files",
                        format_bytes(shader_stats.bytes),
                        shader_stats.files
                    ),
                    "Empty stale shader builds and the CRL cache",
                    vec!["Empty D3DSCache, DirectX ShaderCache and CryptnetUrlCache".to_string()],
                )
                .with_reclaimable_bytes(shader_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 6. Windows Recycle Bin
        send_progress(
            &progress_tx,
            self.id(),
            7,
            "Checking the Windows Recycle Bin...",
            Some("Scanning $Recycle.Bin on the system drives..."),
        )
        .await;

        let recycle_dirs = self.paths.recycle_bins.clone();
        let recycle_stats = measure_dirs(recycle_dirs, scan_recycle_bin_contents).await;

        if worth_reporting(recycle_stats, threshold_bytes) {
            let recycle_issue = Issue::new(
                "sys_clean_recycle_bin",
                self.id(),
                format!(
                    "Windows Recycle Bin ({}, {} items)",
                    format_bytes(recycle_stats.bytes),
                    recycle_stats.files
                ),
                "System & Cache Cleaner",
                Severity::Info,
                // Emptying the bin permanently deletes user files (no restore
                // point recovers them), so it starts unselected as an opt-in
                // cleanup without being labeled red High risk (no reboot or
                // system change is involved, #396).
                RiskScore::Medium,
                "Your Recycle Bin holds deleted files on the local drives. Other accounts' Recycle Bins are left alone. WARNING: emptying it is permanent — not even the system restore point brings these files back.",
                format!(
                    "Recycle Bin contents: {} across {} deleted items on the local drives",
                    format_bytes(recycle_stats.bytes),
                    recycle_stats.files
                ),
                "Permanently empty your Recycle Bin on the local drives (irreversible)",
                vec![
                    "Run PowerShell Clear-RecycleBin -Force for each local drive".to_string(),
                    r"Delete what the shell leaves behind in your folder of $Recycle.Bin on those drives".to_string(),
                ],
            )
            .with_reclaimable_bytes(recycle_stats.bytes)
            .with_deletes_files(true)
            .with_selected(false);
            issues.push(recycle_issue);
        }

        // 7. Extended System Temp Directories
        send_progress(
            &progress_tx,
            self.id(),
            8,
            "Checking the extended system temp directories...",
            Some("Scanning systemprofile Temp and SystemTemp..."),
        )
        .await;

        let system_temp_dirs = discover_system_temp_dirs(&sys_root);
        let min_age = self.paths.temp_min_age;
        let system_temp_stats =
            measure_dirs(system_temp_dirs, move |dir| scan_temp_dir(dir, min_age)).await;

        if worth_reporting(system_temp_stats, threshold_bytes) {
            issues.push(
                Issue::new(
                    "sys_clean_system_temp",
                    self.id(),
                    format!(
                        "Extended system temp directories ({}, {} files)",
                        format_bytes(system_temp_stats.bytes),
                        system_temp_stats.files
                    ),
                    "System & Cache Cleaner",
                    Severity::Info,
                    RiskScore::Low,
                    "System services (systemprofile) and the Windows SystemTemp directory accumulate temporary data from background services.",
                    format!(
                        "Extended system temp directories: {} across {} files",
                        format_bytes(system_temp_stats.bytes),
                        system_temp_stats.files
                    ),
                    "Clean the extended system temp directories (files in use and files written in the last day are skipped)",
                    vec!["Clean systemprofile\\AppData\\Local\\Temp and SystemTemp".to_string()],
                )
                .with_reclaimable_bytes(system_temp_stats.bytes)
                .with_deletes_files(true),
            );
        }

        // 8. Superseded OEM Driver Store packages & expired Windows.old
        let dbg = DebugTrace::scan(self.id(), progress_tx.clone(), self.config.verbose_logging);
        send_progress(
            &progress_tx,
            self.id(),
            8,
            "Checking Driver Store packages and Windows.old...",
            Some("Checking pnputil /enum-drivers and expired Windows.old..."),
        )
        .await;
        let ds_scan =
            driver_store::scan_driver_store(&self.runner, self.id(), &self.paths.sys_root, &dbg)
                .await;
        if let Some(issue) = ds_scan.issue {
            issues.push(issue);
        }
        for note in ds_scan.not_checked {
            self.not_checked.push(note);
        }

        let win_old_scan = windows_old::scan_windows_old(self.id(), &self.paths.sys_root).await;
        if let Some(issue) = win_old_scan.issue {
            issues.push(issue);
        }
        for note in win_old_scan.not_checked {
            self.not_checked.push(note);
        }

        // 9. WinSxS Component Store Deep Clean
        let store_before = self.probe_component_store();
        let cached_analysis = store_before.as_ref().and_then(|state| {
            let cached = self.paths.load_winsxs_analysis_cache()?;
            cached
                .reusable_for(state, self.now_unix(), self.cache_max_age)
                .cloned()
        });

        if let Some(analysis) = cached_analysis {
            let count = analysis.reclaimable_packages;
            let modified = store_before
                .as_ref()
                .map(|s| s.last_modified_utc.as_str())
                .unwrap_or("unknown");
            send_progress(
                &progress_tx,
                self.id(),
                95,
                "Component store unchanged since the last check (cached)",
                Some(&format!(
                    "Skipped DISM /AnalyzeComponentStore: CBS markers unchanged (LastModified_UTC {modified}), no restart pending, and last analysis is less than {} hours old. Reusing {count} reclaimable package(s).",
                    self.cache_max_age.as_secs() / 3600
                )),
            )
            .await;
            self.apply_winsxs_analysis(&analysis, &mut issues, &progress_tx)
                .await;
        } else {
            self.runner.after_pending_powershell().await;
            let last_time = self.paths.last_analysis_duration();
            let expected = last_time.unwrap_or(ANALYSIS_EXPECTED_DEFAULT);
            let step = match last_time {
                Some(took) => format!(
                    "Analysing the WinSxS component store (DISM, took {} last time)...",
                    minutes_and_seconds(took)
                ),
                None => "Analysing the WinSxS component store (DISM, can take several minutes)..."
                    .to_string(),
            };
            send_progress(
                &progress_tx,
                self.id(),
                ANALYSIS_STARTS_AT,
                &step,
                Some(&format!("dism.exe {}", DISM_ANALYZE_ARGS.join(" "))),
            )
            .await;

            let started = Instant::now();
            let dism_check = {
                let analysis =
                    self.runner
                        .run("dism.exe", DISM_ANALYZE_ARGS, self.analysis_timeout);
                tokio::pin!(analysis);
                let mut tick = tokio::time::interval(self.analysis_tick);
                loop {
                    tokio::select! {
                        biased;
                        out = &mut analysis => break out,
                        _ = tick.tick() => {
                            send_progress(
                                &progress_tx,
                                self.id(),
                                analysis_percent(started.elapsed(), expected),
                                &step,
                                None,
                            )
                            .await;
                        }
                    }
                }
            };
            if dism_check.as_ref().is_ok_and(dism_finished) {
                self.paths.remember_analysis_duration(started.elapsed());
            }

            let unfinished = match &dism_check {
                Ok(out) if dism_finished(out) => None,
                Ok(out) => Some(match out.exit_code {
                    Some(code) => format!("DISM ended with exit code {code}"),
                    None => "DISM ended without an exit code".to_string(),
                }),
                Err(err) => Some(err.clone()),
            };
            if let Some(reason) = unfinished {
                self.not_checked
                    .push(store_not_checked(&reason, self.analysis_timeout));
                send_progress(
                    &progress_tx,
                    self.id(),
                    99,
                    "Component store not checked",
                    Some(&format!(
                        "The component store analysis did not finish, so this scan cannot say whether it holds packages to reclaim: {reason}"
                    )),
                )
                .await;
            }

            if let Some(out) = dism_check.ok().filter(dism_finished) {
                let analysis = parse_winsxs_analysis(&out.stdout);
                if analysis.parsed_reclaimable_packages.is_some() {
                    if out.exit_code != Some(DISM_DONE_RESTART_PENDING) {
                        let store_after = self.probe_component_store();
                        if let Some(state) = store_after
                            && store_before.as_ref() == Some(&state)
                            && state.is_cacheable()
                        {
                            self.paths
                                .save_winsxs_analysis_cache(&CachedWinSxSAnalysis::new(
                                    self.now_unix(),
                                    state,
                                    analysis.clone(),
                                ));
                        } else if store_before.is_some() {
                            self.paths.clear_winsxs_analysis_cache();
                        }
                    } else {
                        self.paths.clear_winsxs_analysis_cache();
                    }
                }
                self.apply_winsxs_analysis(&analysis, &mut issues, &progress_tx)
                    .await;
            }
        }

        send_progress(
            &progress_tx,
            self.id(),
            100,
            "System and cache diagnostics complete",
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
        let dbg = DebugTrace::fix(issue_id, progress_tx.clone(), self.config.verbose_logging);

        match issue_id {
            "sys_clean_winsxs" => self
                .clean_component_store(issue_id, progress_tx)
                .await
                .map(|repaired| repaired.message()),
            "sys_clean_delivery_optimization" => {
                // The cmdlet runs *first*: it asks the Delivery Optimization
                // service to release and flush its own cache. `-ErrorAction Stop`
                // ensures a non-terminating cmdlet error fails cleanly instead
                // of exiting 0 and hiding locked-file failures from `cleanup_result`.
                dbg.section("Delivery Optimization cache").await;
                let ps = dbg
                    .run_powershell(
                        &self.runner,
                        "Delete-DeliveryOptimizationCache -Force -ErrorAction Stop",
                        Duration::from_secs(30),
                    )
                    .await;
                let cmdlet_ok = matches!(&ps, Ok(out) if out.success);
                dbg.kv(
                    "cmdlet",
                    if cmdlet_ok {
                        "flushed the cache"
                    } else {
                        "did not flush - sweeping the directories instead"
                    },
                )
                .await;

                let wudo_dirs = discover_delivery_optimization_dirs(&self.paths.sys_root);
                let total_clean =
                    Self::clean_dirs_reporting(wudo_dirs, clean_path_contents, &dbg).await;

                if !cmdlet_ok {
                    return cleanup_result(
                        "Delivery Optimization (WUDO) cache cleaned",
                        total_clean,
                    );
                }
                Ok(format!(
                    "Delivery Optimization (WUDO) cache cleaned: cmdlet executed, {} further files deleted ({} freed, {} locked files skipped).",
                    total_clean.deleted_files,
                    format_bytes(total_clean.freed_bytes),
                    total_clean.skipped_locked
                ))
            }
            "sys_clean_browser_cache" => {
                dbg.section("browser caches").await;
                let browser_dirs =
                    discover_browser_cache_dirs(&self.paths.local_app_data, &self.paths.app_data);
                let total_clean =
                    Self::clean_dirs_reporting(browser_dirs, clean_path_contents, &dbg).await;
                cleanup_result("Browser caches cleaned", total_clean)
            }
            "sys_clean_setup_logs" => {
                dbg.section("Windows setup & system logs").await;
                let setup_log_dirs = discover_setup_log_dirs(&self.paths.sys_root);
                let total_clean =
                    Self::clean_dirs_reporting(setup_log_dirs, clean_log_dir_files, &dbg).await;
                cleanup_result("Windows setup & system logs cleaned", total_clean)
            }
            "sys_clean_error_reporting" => {
                dbg.section("error reports & crash dumps").await;
                let wer_dirs =
                    discover_wer_and_dump_dirs(&self.paths.local_app_data, &self.paths.prog_data);
                let total_clean =
                    Self::clean_dirs_reporting(wer_dirs, clean_path_contents, &dbg).await;
                cleanup_result("Windows error reports & crash dumps cleaned", total_clean)
            }
            "sys_clean_shader_certs" => {
                dbg.section("DirectX shader & certificate caches").await;
                let shader_dirs = discover_shader_and_cert_dirs(
                    &self.paths.local_app_data,
                    &self.paths.user_profile,
                );
                let total_clean =
                    Self::clean_dirs_reporting(shader_dirs, clean_path_contents, &dbg).await;
                cleanup_result("DirectX shader & certificate caches cleaned", total_clean)
            }
            "sys_clean_recycle_bin" => {
                dbg.section("emptying the Recycle Bin").await;
                dbg.hint(
                    "Clear-RecycleBin without -DriveLetter walks every drive PowerShell can see, mapped network drives included, and a single unusable drive fails the whole call",
                )
                .await;

                let out = dbg
                    .run_powershell(&self.runner, RECYCLE_BIN_SCRIPT, Duration::from_secs(60))
                    .await?;

                let report = RecycleBinReport::parse(&out.stdout);
                for (drive, outcome) in &report.drives {
                    match outcome {
                        Ok(()) => dbg.kv(&format!("drive {}:", drive), "emptied").await,
                        Err(msg) => {
                            dbg.warn(format!("drive {}: refused - {}", drive, msg))
                                .await
                        }
                    }
                }

                dbg.section("leftover entries on disk").await;
                dbg.kv(
                    "scope",
                    "this account's folder in $Recycle.Bin on each fixed drive",
                )
                .await;
                let has_existing_bin = self.paths.recycle_bins.iter().any(|p| p.exists());
                let leftovers = Self::clean_dirs_reporting(
                    self.paths.recycle_bins.clone(),
                    clean_recycle_bin_contents,
                    &dbg,
                )
                .await;

                report.into_result(leftovers, out.success, has_existing_bin, || {
                    failure_reason(&out)
                })
            }
            "sys_clean_system_temp" => {
                dbg.section("extended system temp directories").await;
                let system_temp_dirs = discover_system_temp_dirs(&self.paths.sys_root);
                let min_age = self.paths.temp_min_age;
                let total_clean = Self::clean_dirs_reporting(
                    system_temp_dirs,
                    move |dir| clean_temp_dir(dir, min_age),
                    &dbg,
                )
                .await;
                cleanup_result("Extended system temp directories cleaned", total_clean)
            }
            driver_store::ISSUE_ID => {
                driver_store::fix_driver_store(&self.runner, &self.paths.sys_root, &dbg)
                    .await
                    .map(|repaired| repaired.message())
            }
            windows_old::ISSUE_ID => windows_old::fix_windows_old(&self.paths.sys_root, &dbg)
                .await
                .map(|repaired| repaired.message()),
            _ => Err(format!("Unknown issue ID: {}", issue_id)),
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        match issue_id {
            "sys_clean_winsxs" => self.clean_component_store(issue_id, progress_tx).await,
            driver_store::ISSUE_ID => {
                let dbg = DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging);
                driver_store::fix_driver_store(&self.runner, &self.paths.sys_root, &dbg).await
            }
            windows_old::ISSUE_ID => {
                let dbg = DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging);
                windows_old::fix_windows_old(&self.paths.sys_root, &dbg).await
            }
            _ => self.fix(issue_id, progress_tx).await.map(Repaired::Changed),
        }
    }

    async fn repair_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: CancellationToken,
    ) -> Option<Result<Repaired, String>> {
        match issue_id {
            "sys_clean_winsxs" => {
                self.clean_component_store_cancellable(issue_id, progress_tx, cancel)
                    .await
            }
            _ => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    res = self.repair(issue_id, progress_tx) => Some(res),
                }
            }
        }
    }
}

/// Empty the Recycle Bin one drive at a time, naming each drive in the output.
///
/// `Get-Volume -ErrorAction Stop` ensures a WMI/storage query failure exits
/// non-zero instead of silently producing zero `DRIVE` lines.
const RECYCLE_BIN_SCRIPT: &str = r#"
$ErrorActionPreference = 'Continue'
foreach ($vol in Get-Volume -ErrorAction Stop) {
    if (-not $vol.DriveLetter) { continue }
    if ($vol.DriveType -ne 'Fixed') { continue }
    $letter = $vol.DriveLetter
    try {
        Clear-RecycleBin -DriveLetter $letter -Force -Confirm:$false -ErrorAction Stop
        Write-Output "DRIVE $letter OK"
    } catch {
        Write-Output "DRIVE $letter ERR $($_.Exception.Message -replace '\s+', ' ')"
    }
}
"#;

/// Per-drive outcome parsed out of [`RECYCLE_BIN_SCRIPT`]'s output.
#[derive(Debug, Default, PartialEq, Eq)]
struct RecycleBinReport {
    /// Drive letter and whether it could be emptied, in the script's order.
    drives: Vec<(String, Result<(), String>)>,
}

impl RecycleBinReport {
    fn parse(stdout: &str) -> Self {
        let mut drives = Vec::new();
        for line in stdout.lines() {
            let Some(rest) = line.trim().strip_prefix("DRIVE ") else {
                continue;
            };
            let mut parts = rest.splitn(3, ' ');
            let (Some(letter), Some(status)) = (parts.next(), parts.next()) else {
                continue;
            };
            let detail = parts.next().unwrap_or("").trim();
            let outcome = match status {
                "OK" => Ok(()),
                _ if detail.is_empty() => Err("no reason reported".to_string()),
                _ => Err(detail.to_string()),
            };
            drives.push((letter.to_string(), outcome));
        }
        Self { drives }
    }

    /// Turn the per-drive outcomes and the leftover sweep into one result.
    fn into_result(
        self,
        leftovers: CleanStats,
        shell_ok: bool,
        has_existing_bin: bool,
        shell_failure: impl FnOnce() -> String,
    ) -> Result<String, String> {
        let cleared: Vec<String> = self
            .drives
            .iter()
            .filter(|(_, outcome)| outcome.is_ok())
            .map(|(letter, _)| format!("{}:", letter))
            .collect();
        let refused: Vec<String> = self
            .drives
            .iter()
            .filter_map(|(letter, outcome)| {
                outcome
                    .as_ref()
                    .err()
                    .map(|msg| format!("{}: {}", letter, msg))
            })
            .collect();

        let swept = if leftovers.deleted_files > 0 {
            format!(
                " {} leftover entries removed from disk ({} freed).",
                leftovers.deleted_files,
                format_bytes(leftovers.freed_bytes)
            )
        } else {
            String::new()
        };

        if !cleared.is_empty() {
            return Ok(if refused.is_empty() {
                format!(
                    "Windows Recycle Bin emptied successfully on every drive ({}).{}",
                    cleared.join(", "),
                    swept
                )
            } else {
                format!(
                    "Windows Recycle Bin emptied on {} - refused on {}.{}",
                    cleared.join(", "),
                    refused.join("; "),
                    swept
                )
            });
        }

        // Nothing the shell would admit to clearing. The sweep decides.
        if leftovers.deleted_files > 0 {
            let reason = if refused.is_empty() {
                shell_failure()
            } else {
                refused.join("; ")
            };
            return Ok(format!(
                "Windows Recycle Bin: the shell cleared nothing ({}), but{}",
                reason,
                swept.trim_end_matches('.')
            ));
        }

        if leftovers.locked_bytes > 0 {
            return Err(format!(
                "Failed to empty the Recycle Bin: {} locked file(s) ({} still in use) could not be removed.",
                leftovers.skipped_locked,
                format_bytes(leftovers.locked_bytes)
            ));
        }

        if self.drives.is_empty() && has_existing_bin {
            return Err(format!(
                "Failed to empty the Recycle Bin: no fixed drives were reported by PowerShell ({}).",
                shell_failure()
            ));
        }

        if refused.is_empty() && shell_ok {
            return Ok("Windows Recycle Bin emptied successfully on every drive.".to_string());
        }

        Err(format!(
            "Failed to empty the Recycle Bin: {}",
            if refused.is_empty() {
                shell_failure()
            } else {
                refused.join("; ")
            }
        ))
    }
}

/// What is still sitting in `dir` after a sweep, up to `limit` entries.
fn remaining_entries(dir: &Path, limit: usize) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .take(limit)
        .map(|entry| {
            let size = entry
                .metadata()
                .map(|m| format_bytes(m.len()))
                .unwrap_or_else(|_| "size unknown".to_string());
            format!("{} ({})", entry.path().display(), size)
        })
        .collect()
}

/// The most informative reason a command can give for having failed.
fn failure_reason(out: &crate::utils::cmd::CmdOutput) -> String {
    for stream in [out.stderr.trim(), out.stdout.trim()] {
        if !stream.is_empty() {
            return stream.to_string();
        }
    }
    format!(
        "the command exited with code {} without writing any reason - it was suppressed rather than absent",
        out.exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    )
}
