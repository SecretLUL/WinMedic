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
    scan_count: Mutex<Option<(u32, Instant)>>,
    scan_count_max_age: Duration,
    analysis_tick: Duration,
    analysis_timeout: Duration,
    verify_timeout: Duration,
    store_probe: Option<StoreStateProbe>,
    cache_max_age: Duration,
    clock: Option<UnixClock>,
    not_checked: crate::modules::Unchecked,
}

#[derive(Clone, Copy)]
enum CacheScanKind {
    Recursive,
    LogFiles,
    RecycleBin,
    TempMinAge,
}

struct CacheScanSpec {
    progress_pct: u8,
    step_label: &'static str,
    step_detail: &'static str,
    issue_id: &'static str,
    title_prefix: &'static str,
    count_unit: &'static str,
    risk: RiskScore,
    default_selected: bool,
    description: &'static str,
    details_prefix: &'static str,
    details_suffix: &'static str,
    recommended_fix: &'static str,
    steps: &'static [&'static str],
    discover: fn(&CleanerPaths) -> Vec<PathBuf>,
    scan_kind: CacheScanKind,
}

const CACHE_SCAN_TARGETS: &[CacheScanSpec] = &[
    CacheScanSpec {
        progress_pct: 2,
        step_label: "Checking the Delivery Optimization (WUDO) cache...",
        step_detail: "Scanning the WUDO cache directories...",
        issue_id: "sys_clean_delivery_optimization",
        title_prefix: "Delivery Optimization (WUDO) cache",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "Windows Update Delivery Optimization (WUDO) stores downloaded update fragments for peer-to-peer distribution on the local network.",
        details_prefix: "WUDO cache size",
        details_suffix: "files",
        recommended_fix: "Run the Delivery Optimization cleanup cmdlet and sweep any remaining cache files",
        steps: &[
            "Run PowerShell Delete-DeliveryOptimizationCache -Force",
            "Empty the Delivery Optimization cache directories",
        ],
        discover: |p| discover_delivery_optimization_dirs(&p.sys_root),
        scan_kind: CacheScanKind::Recursive,
    },
    CacheScanSpec {
        progress_pct: 3,
        step_label: "Checking browser caches (Chrome, Edge, Brave, Opera, Firefox)...",
        step_detail: "Scanning the installed Chromium and Firefox profiles...",
        issue_id: "sys_clean_browser_cache",
        title_prefix: "Browser caches (Chrome, Edge, Brave, Opera, Firefox)",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "Browsers keep HTTP and script caches for faster load times. These caches can grow to several gigabytes. Chrome, Edge, Brave, every installed Opera flavour and Firefox are covered, across all of their profiles.",
        details_prefix: "Total browser cache size",
        details_suffix: "files in the detected profiles",
        recommended_fix: "Clean browser caches (files held by active browser sessions are safely skipped)",
        steps: &["Empty the Chrome / Edge / Brave / Opera / Firefox cache directories"],
        discover: |p| discover_browser_cache_dirs(&p.local_app_data, &p.app_data),
        scan_kind: CacheScanKind::Recursive,
    },
    CacheScanSpec {
        progress_pct: 4,
        step_label: "Checking Windows setup & system logs...",
        step_detail: "Scanning the Panther, CBS, DISM and MoSetup logs...",
        issue_id: "sys_clean_setup_logs",
        title_prefix: "Windows setup & system logs",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "Windows setup (Panther/MoSetup), CBS and DISM servicing logs accumulate historical diagnostic reports.",
        details_prefix: "Setup and system logs",
        details_suffix: "files",
        recommended_fix: "Remove old setup, CBS and DISM logs (CBS.log and the CbsPersist logs, which System Integrity reads, are kept)",
        steps: &[
            "Clean the Panther, CBS, DISM and MoSetup log directories, keeping CBS.log and CbsPersist_*.log",
        ],
        discover: |p| discover_setup_log_dirs(&p.sys_root),
        scan_kind: CacheScanKind::LogFiles,
    },
    CacheScanSpec {
        progress_pct: 5,
        step_label: "Checking Windows error reports & crash dumps...",
        step_detail: "Scanning the WER archives and CrashDumps...",
        issue_id: "sys_clean_error_reporting",
        title_prefix: "Windows error reports & crash dumps",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "Windows Error Reporting (WER) and minidumps/CrashDumps store crash reports and memory images.",
        details_prefix: "Error reports & crash dumps",
        details_suffix: "files",
        recommended_fix: "Delete stored crash dumps and WER report archives",
        steps: &["Empty WER ReportArchive, ReportQueue and %LOCALAPPDATA%\\CrashDumps"],
        discover: |p| discover_wer_and_dump_dirs(&p.local_app_data, &p.prog_data),
        scan_kind: CacheScanKind::Recursive,
    },
    CacheScanSpec {
        progress_pct: 6,
        step_label: "Checking DirectX shader & certificate caches...",
        step_detail: "Scanning D3DSCache, DirectX ShaderCache and CryptnetUrlCache...",
        issue_id: "sys_clean_shader_certs",
        title_prefix: "DirectX shader & certificate caches",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "DirectX shader caches and CryptnetUrlCache (CRL/OCSP certificate validation) store compiled shader bytecode and certificate metadata.",
        details_prefix: "Shader & certificate caches",
        details_suffix: "files",
        recommended_fix: "Empty stale shader builds and the CRL cache",
        steps: &["Empty D3DSCache, DirectX ShaderCache and CryptnetUrlCache"],
        discover: |p| discover_shader_and_cert_dirs(&p.local_app_data, &p.user_profile),
        scan_kind: CacheScanKind::Recursive,
    },
    CacheScanSpec {
        progress_pct: 7,
        step_label: "Checking the Windows Recycle Bin...",
        step_detail: "Scanning $Recycle.Bin on the system drives...",
        issue_id: "sys_clean_recycle_bin",
        title_prefix: "Windows Recycle Bin",
        count_unit: "items",
        // Permanent user-file deletion: opt-in (unselected) without red High risk.
        risk: RiskScore::Medium,
        default_selected: false,
        description: "Your Recycle Bin holds deleted files on the local drives. Other accounts' Recycle Bins are left alone. WARNING: emptying it is permanent — not even the system restore point brings these files back.",
        details_prefix: "Recycle Bin contents",
        details_suffix: "deleted items on the local drives",
        recommended_fix: "Permanently empty your Recycle Bin on the local drives (irreversible)",
        steps: &[
            "Run PowerShell Clear-RecycleBin -Force for each local drive",
            r"Delete what the shell leaves behind in your folder of $Recycle.Bin on those drives",
        ],
        discover: |p| p.recycle_bins.clone(),
        scan_kind: CacheScanKind::RecycleBin,
    },
    CacheScanSpec {
        progress_pct: 8,
        step_label: "Checking the extended system temp directories...",
        step_detail: "Scanning systemprofile Temp and SystemTemp...",
        issue_id: "sys_clean_system_temp",
        title_prefix: "Extended system temp directories",
        count_unit: "files",
        risk: RiskScore::Low,
        default_selected: true,
        description: "System services (systemprofile) and the Windows SystemTemp directory accumulate temporary data from background services.",
        details_prefix: "Extended system temp directories",
        details_suffix: "files",
        recommended_fix: "Clean the extended system temp directories (files in use and files written in the last day are skipped)",
        steps: &["Clean systemprofile\\AppData\\Local\\Temp and SystemTemp"],
        discover: |p| discover_system_temp_dirs(&p.sys_root),
        scan_kind: CacheScanKind::TempMinAge,
    },
];

const SCAN_COUNT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

impl SystemCleanerModule {
    pub fn new(config: ModuleConfig) -> Self {
        Self::with_runner_and_paths(
            config,
            Arc::new(SystemCommandRunner::new()),
            CleanerPaths::from_env(),
        )
    }

    /// Uses [`CleanerPaths::inert`] so tests never scan or touch host directories.
    pub fn with_runner(config: ModuleConfig, runner: Arc<dyn CommandRunner>) -> Self {
        Self::with_runner_and_paths(config, runner, CleanerPaths::inert())
    }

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

    pub fn with_store_probe<F>(mut self, probe: F) -> Self
    where
        F: Fn() -> Option<ComponentStoreState> + Send + Sync + 'static,
    {
        self.store_probe = Some(Arc::new(probe));
        self
    }

    pub fn with_cache_max_age(mut self, max_age: Duration) -> Self {
        self.cache_max_age = max_age;
        self
    }

    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        self.clock = Some(Arc::new(clock));
        self
    }

    pub fn with_scan_count_max_age(mut self, max_age: Duration) -> Self {
        self.scan_count_max_age = max_age;
        self
    }

    pub fn with_analysis_timeout(mut self, limit: Duration) -> Self {
        self.analysis_timeout = limit;
        self
    }

    pub fn with_verify_timeout(mut self, limit: Duration) -> Self {
        self.verify_timeout = limit;
        self
    }

    pub fn with_analysis_tick(mut self, tick: Duration) -> Self {
        self.analysis_tick = tick;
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
            .map_or_else(|| chrono::Utc::now().timestamp(), |c| c())
    }

    fn take_scan_count(&self) -> Option<u32> {
        let (count, at) = self.scan_count.lock().ok()?.take()?;
        (at.elapsed() <= self.scan_count_max_age).then_some(count)
    }

    fn cleanup_threshold_bytes(&self) -> u64 {
        self.config
            .temp_clean_threshold_mb
            .saturating_mul(1024 * 1024)
    }

    async fn scan_cache_target(
        &self,
        spec: &CacheScanSpec,
        threshold_bytes: u64,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) -> Option<Issue> {
        send_progress(
            progress_tx,
            self.id(),
            spec.progress_pct,
            spec.step_label,
            Some(spec.step_detail),
        )
        .await;
        let dirs = (spec.discover)(&self.paths);
        let stats = match spec.scan_kind {
            CacheScanKind::Recursive => measure_dirs(dirs, scan_path_recursive).await,
            CacheScanKind::LogFiles => measure_dirs(dirs, scan_log_dir_files).await,
            CacheScanKind::RecycleBin => measure_dirs(dirs, scan_recycle_bin_contents).await,
            CacheScanKind::TempMinAge => {
                let min_age = self.paths.temp_min_age;
                measure_dirs(dirs, move |dir| scan_temp_dir(dir, min_age)).await
            }
        };
        if !worth_reporting(stats, threshold_bytes) {
            return None;
        }
        let issue = Issue::new(
            spec.issue_id,
            self.id(),
            format!(
                "{} ({}, {} {})",
                spec.title_prefix,
                format_bytes(stats.bytes),
                stats.files,
                spec.count_unit
            ),
            "System & Cache Cleaner",
            Severity::Info,
            spec.risk,
            spec.description,
            format!(
                "{}: {} across {} {}",
                spec.details_prefix,
                format_bytes(stats.bytes),
                stats.files,
                spec.details_suffix
            ),
            spec.recommended_fix,
            spec.steps.iter().map(|s| (*s).to_string()).collect(),
        )
        .with_reclaimable_bytes(stats.bytes)
        .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
        .with_fix_kind(spec.issue_id)
        .with_deletes_files(true);
        Some(if spec.default_selected {
            issue
        } else {
            issue.with_selected(false)
        })
    }

    async fn scan_winsxs_store(
        &self,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        let store_before = self.probe_component_store();
        let cached_analysis = store_before.as_ref().and_then(|state| {
            self.paths
                .load_winsxs_analysis_cache()?
                .reusable_for(state, self.now_unix(), self.cache_max_age)
                .cloned()
        });
        if let Some(analysis) = cached_analysis {
            let count = analysis.reclaimable_packages;
            let modified = store_before
                .as_ref()
                .map_or("unknown", |s| s.last_modified_utc.as_str());
            send_progress(
                progress_tx,
                self.id(),
                95,
                "Component store unchanged since the last check (cached)",
                Some(&format!(
                    "Skipped DISM /AnalyzeComponentStore: CBS markers unchanged (LastModified_UTC {modified}), no restart pending, and last analysis is less than {} hours old. Reusing {count} reclaimable package(s).",
                    self.cache_max_age.as_secs() / 3600
                )),
            )
            .await;
            self.apply_winsxs_analysis(&analysis, issues, progress_tx)
                .await;
            return;
        }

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
            progress_tx,
            self.id(),
            ANALYSIS_STARTS_AT,
            &step,
            Some(&format!("dism.exe {}", DISM_ANALYZE_ARGS.join(" "))),
        )
        .await;

        let started = Instant::now();
        let dism_check = {
            let analysis = self
                .runner
                .run("dism.exe", DISM_ANALYZE_ARGS, self.analysis_timeout);
            tokio::pin!(analysis);
            let mut tick = tokio::time::interval(self.analysis_tick);
            loop {
                tokio::select! {
                    biased;
                    out = &mut analysis => break out,
                    _ = tick.tick() => {
                        send_progress(progress_tx, self.id(), analysis_percent(started.elapsed(), expected), &step, None).await;
                    }
                }
            }
        };
        if dism_check.as_ref().is_ok_and(dism_finished) {
            self.paths.remember_analysis_duration(started.elapsed());
        }

        let unfinished = match &dism_check {
            Ok(out) if dism_finished(out) => None,
            Ok(out) => Some((
                false,
                match out.exit_code {
                    Some(code) => format!("DISM ended with exit code {code}"),
                    None => "DISM ended without an exit code".to_string(),
                },
            )),
            Err(err) => Some((err.is_timeout(), err.message.clone())),
        };
        if let Some((timed_out, reason)) = unfinished {
            self.not_checked
                .push(store_not_checked(timed_out, self.analysis_timeout));
            send_progress(
                progress_tx,
                self.id(),
                99,
                "Component store not checked",
                Some(&format!("The component store analysis did not finish, so this scan cannot say whether it holds packages to reclaim: {reason}")),
            )
            .await;
        }

        if let Some(out) = dism_check.ok().filter(dism_finished) {
            let analysis = parse_winsxs_analysis(&out.stdout);
            if analysis.parsed_reclaimable_packages.is_some() {
                if out.exit_code != Some(DISM_DONE_RESTART_PENDING)
                    && let Some(state) = self.probe_component_store()
                    && store_before.as_ref() == Some(&state)
                    && state.is_cacheable()
                {
                    self.paths
                        .save_winsxs_analysis_cache(&CachedWinSxSAnalysis::new(
                            self.now_unix(),
                            state,
                            analysis.clone(),
                        ));
                } else if out.exit_code == Some(DISM_DONE_RESTART_PENDING) || store_before.is_some()
                {
                    self.paths.clear_winsxs_analysis_cache();
                }
            }
            self.apply_winsxs_analysis(&analysis, issues, progress_tx)
                .await;
        }
    }

    async fn clean_dirs_reporting<F>(dirs: Vec<PathBuf>, sweep: F, dbg: &DebugTrace) -> CleanStats
    where
        F: Fn(&Path) -> CleanStats + Send + Copy + 'static,
    {
        if !dbg.is_enabled() {
            return sweep_blocking(move || {
                let mut total = CleanStats::default();
                for dir in &dirs {
                    total.add(sweep(dir));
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
                    dbg.warn(format!("locked: {path}")).await;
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
            total.add(stats);
        }
        total
    }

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

    async fn apply_winsxs_analysis(
        &self,
        analysis: &WinSxSAnalysis,
        issues: &mut Vec<Issue>,
        progress_tx: &Option<Sender<ModuleProgress>>,
    ) {
        let Some(found) = analysis.parsed_reclaimable_packages else {
            self.not_checked.push(WINSXS_UNPARSEABLE_NOT_CHECKED);
            send_progress(
                progress_tx,
                self.id(),
                99,
                "Component store not checked",
                Some(WINSXS_UNPARSEABLE_NOT_CHECKED),
            )
            .await;
            return;
        };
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
                Some(&format!("DISM reports {found} reclaimable packages, as many as the last StartComponentCleanup left: it does not remove them. No finding raised until DISM reports a different number.")),
            )
            .await;
        } else if found > 0 {
            let mut details = Vec::new();
            if let Some(size) = &analysis.reported_size {
                details.push(format!("Explorer size: {size}"));
            }
            if let Some(backups) = &analysis.backups_size {
                details.push(format!("Backups: {backups}"));
            }
            if let Some(cache) = &analysis.cache_size {
                details.push(format!("Cache & temp: {cache}"));
            }
            details.push(format!("Reclaimable packages: {found}"));
            issues.push(
                Issue::new(
                    "sys_clean_winsxs",
                    self.id(),
                    format!("WinSxS component store cleanup recommended ({found} reclaimable packages)"),
                    "System & Cache Cleaner",
                    Severity::Warning,
                    RiskScore::Medium,
                    "The Windows component store (WinSxS) holds superseded update packages and backup data that can safely be reclaimed.",
                    details.join(" | "),
                    "Clean the WinSxS component store via DISM (dism.exe /Online /Cleanup-Image /StartComponentCleanup)",
                    vec![
                        "Run dism.exe /Online /Cleanup-Image /StartComponentCleanup (may take several minutes)".to_string(),
                        "Count the reclaimable packages again (dism.exe /Online /Cleanup-Image /AnalyzeComponentStore) and remember how many the cleanup left".to_string(),
                    ],
                )
                .with_pace(RepairPace::Minutes)
                .with_frees_unmeasured(true)
                .with_deletes_files(true)
                .with_repair_phase(crate::engine::issue::RepairPhase::StorageAndCleanup)
                .with_fix_kind("sys_clean_winsxs"),
            );
        } else if analysis.cleanup_recommended {
            send_progress(
                progress_tx,
                self.id(),
                99,
                "Component store cleanup has nothing to reclaim",
                Some(&format!(
                    "DISM recommends a component store cleanup but reports 0 reclaimable packages{}. StartComponentCleanup has nothing to remove; that size sits in backups and disabled features, which only '/ResetBase' reclaims - at the price of no longer being able to uninstall any installed update. No finding raised.",
                    analysis.backups_size.as_ref().map(|b| format!(" ({b} in backups and disabled features)")).unwrap_or_default()
                )),
            )
            .await;
        }
    }

    async fn clean_component_store(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, String> {
        self.clean_component_store_cancellable(issue_id, progress_tx, CancellationToken::new())
            .await
            .unwrap_or_else(|| Err("Cancelled by the user.".to_string()))
    }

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
                        issue_id, &progress_tx, &dbg, "Counting reclaimable WinSxS packages (DISM)...",
                    ) => res.and_then(|(a, _)| a.parsed_reclaimable_packages),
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
        let out = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            res = dbg.run_streaming(
                &self.runner, "dism.exe", DISM_CLEANUP_ARGS, console_lines(issue_id, progress_tx.as_ref()), SERVICING_TIMEOUT,
            ) => match res {
                Ok(out) => out,
                Err(err) => return Some(Err(err.into())),
            },
        };
        if !dism_finished(&out) {
            return Some(Err(format!(
                "DISM error during StartComponentCleanup: {}",
                out.error_detail()
            )));
        }

        // Drop pre-cleanup cache immediately so cancelled/failed verification leaves no stale numbers.
        self.paths.clear_winsxs_analysis_cache();
        let cleanup_restart_pending = out.exit_code == Some(DISM_DONE_RESTART_PENDING);
        let restart = dism_restart_note(&out);
        let verified = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            res = self.analyze_component_store_for_repair(
                issue_id, &progress_tx, &dbg, "Verifying WinSxS component store after cleanup (DISM)...",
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
            .and_then(|(a, _)| a.parsed_reclaimable_packages);
        let verify_restart_pending = verified
            .as_ref()
            .is_some_and(|(_, exit)| *exit == Some(DISM_DONE_RESTART_PENDING));
        if cleanup_restart_pending || verify_restart_pending {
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
                Repaired::NothingToRemove(if verify_restart_pending {
                    format!(
                        "DISM still reports {left} reclaimable package(s) after StartComponentCleanup while a restart is pending.{restart}"
                    )
                } else {
                    format!(
                        "DISM still reports {left} reclaimable package(s) after StartComponentCleanup, which leaves them in place (for example a checkpoint cumulative update that later updates are built on). This finding comes back only when DISM reports a different number.{restart}"
                    )
                })
            }
            (_, Some(left)) => Repaired::Changed(if verify_restart_pending {
                format!(
                    "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s) while a restart is pending.{restart}"
                )
            } else {
                format!(
                    "WinSxS component store cleaned (StartComponentCleanup finished). DISM still reports {left} reclaimable package(s), which the cleanup leaves in place; this is raised again only when DISM reports a different number.{restart}"
                )
            }),
        }))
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
    /// Weighted higher because DISM component store analysis takes minutes.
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
        for spec in CACHE_SCAN_TARGETS {
            if let Some(issue) = self
                .scan_cache_target(spec, threshold_bytes, &progress_tx)
                .await
            {
                issues.push(issue);
            }
        }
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

        self.scan_winsxs_store(&mut issues, &progress_tx).await;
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
                .map(|r| r.message()),
            "sys_clean_delivery_optimization" => {
                // Flush via cmdlet first so the DO service releases its cache.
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
                let total = Self::clean_dirs_reporting(
                    discover_delivery_optimization_dirs(&self.paths.sys_root),
                    clean_path_contents,
                    &dbg,
                )
                .await;
                if !cmdlet_ok {
                    return cleanup_result("Delivery Optimization (WUDO) cache cleaned", total);
                }
                Ok(format!(
                    "Delivery Optimization (WUDO) cache cleaned: cmdlet executed, {} further files deleted ({} freed, {} locked files skipped).",
                    total.deleted_files,
                    format_bytes(total.freed_bytes),
                    total.skipped_locked
                ))
            }
            "sys_clean_browser_cache"
            | "sys_clean_setup_logs"
            | "sys_clean_error_reporting"
            | "sys_clean_shader_certs"
            | "sys_clean_system_temp" => {
                let (section, label, dirs) = match issue_id {
                    "sys_clean_browser_cache" => (
                        "browser caches",
                        "Browser caches cleaned",
                        discover_browser_cache_dirs(
                            &self.paths.local_app_data,
                            &self.paths.app_data,
                        ),
                    ),
                    "sys_clean_setup_logs" => (
                        "Windows setup & system logs",
                        "Windows setup & system logs cleaned",
                        discover_setup_log_dirs(&self.paths.sys_root),
                    ),
                    "sys_clean_error_reporting" => (
                        "error reports & crash dumps",
                        "Windows error reports & crash dumps cleaned",
                        discover_wer_and_dump_dirs(
                            &self.paths.local_app_data,
                            &self.paths.prog_data,
                        ),
                    ),
                    "sys_clean_shader_certs" => (
                        "DirectX shader & certificate caches",
                        "DirectX shader & certificate caches cleaned",
                        discover_shader_and_cert_dirs(
                            &self.paths.local_app_data,
                            &self.paths.user_profile,
                        ),
                    ),
                    _ => (
                        "extended system temp directories",
                        "Extended system temp directories cleaned",
                        discover_system_temp_dirs(&self.paths.sys_root),
                    ),
                };
                dbg.section(section).await;
                let total = match issue_id {
                    "sys_clean_setup_logs" => {
                        Self::clean_dirs_reporting(dirs, clean_log_dir_files, &dbg).await
                    }
                    "sys_clean_system_temp" => {
                        let min_age = self.paths.temp_min_age;
                        Self::clean_dirs_reporting(
                            dirs,
                            move |dir| clean_temp_dir(dir, min_age),
                            &dbg,
                        )
                        .await
                    }
                    _ => Self::clean_dirs_reporting(dirs, clean_path_contents, &dbg).await,
                };
                cleanup_result(label, total)
            }
            "sys_clean_recycle_bin" => {
                dbg.section("emptying the Recycle Bin").await;
                dbg.hint("Clear-RecycleBin without -DriveLetter walks every drive PowerShell can see, mapped network drives included, and a single unusable drive fails the whole call").await;
                let out = dbg
                    .run_powershell(&self.runner, RECYCLE_BIN_SCRIPT, Duration::from_secs(60))
                    .await?;
                let report = RecycleBinReport::parse(&out.stdout);
                for (drive, outcome) in &report.drives {
                    match outcome {
                        Ok(()) => dbg.kv(&format!("drive {drive}:"), "emptied").await,
                        Err(msg) => dbg.warn(format!("drive {drive}: refused - {msg}")).await,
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
            driver_store::ISSUE_ID => {
                driver_store::fix_driver_store(&self.runner, &self.paths.sys_root, &dbg)
                    .await
                    .map(|r| r.message())
            }
            windows_old::ISSUE_ID => windows_old::fix_windows_old(&self.paths.sys_root, &dbg)
                .await
                .map(|r| r.message()),
            _ => Err(format!("Unknown issue ID: {issue_id}")),
        }
    }

    async fn repair(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
    ) -> Result<Repaired, crate::utils::error::OpError> {
        let res = match issue_id {
            "sys_clean_winsxs" => self.clean_component_store(issue_id, progress_tx).await,
            driver_store::ISSUE_ID => {
                driver_store::fix_driver_store(
                    &self.runner,
                    &self.paths.sys_root,
                    &DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging),
                )
                .await
            }
            windows_old::ISSUE_ID => {
                windows_old::fix_windows_old(
                    &self.paths.sys_root,
                    &DebugTrace::fix(issue_id, progress_tx, self.config.verbose_logging),
                )
                .await
            }
            _ => self.fix(issue_id, progress_tx).await.map(Repaired::Changed),
        };
        res.map_err(crate::utils::error::OpError::from_message)
    }

    async fn repair_cancellable(
        &self,
        issue_id: &str,
        progress_tx: Option<Sender<FixProgress>>,
        cancel: CancellationToken,
    ) -> Option<Result<Repaired, crate::utils::error::OpError>> {
        if issue_id == "sys_clean_winsxs" {
            return self
                .clean_component_store_cancellable(issue_id, progress_tx, cancel)
                .await
                .map(|r| r.map_err(crate::utils::error::OpError::from_message));
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            res = self.repair(issue_id, progress_tx) => Some(res),
        }
    }
}

/// `-ErrorAction Stop` ensures WMI/storage failures exit non-zero instead of emitting zero drives.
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

#[derive(Debug, Default, PartialEq, Eq)]
struct RecycleBinReport {
    drives: Vec<(String, Result<(), String>)>,
}

impl RecycleBinReport {
    fn parse(stdout: &str) -> Self {
        let drives = stdout
            .lines()
            .filter_map(|line| {
                let mut parts = line.trim().strip_prefix("DRIVE ")?.splitn(3, ' ');
                let (letter, status) = (parts.next()?, parts.next()?);
                let detail = parts.next().unwrap_or("").trim();
                let outcome = match status {
                    "OK" => Ok(()),
                    _ if detail.is_empty() => Err("no reason reported".to_string()),
                    _ => Err(detail.to_string()),
                };
                Some((letter.to_string(), outcome))
            })
            .collect();
        Self { drives }
    }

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
            .filter(|(_, o)| o.is_ok())
            .map(|(l, _)| format!("{l}:"))
            .collect();
        let refused: Vec<String> = self
            .drives
            .iter()
            .filter_map(|(l, o)| o.as_ref().err().map(|m| format!("{l}: {m}")))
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
                    "Windows Recycle Bin emptied successfully on every drive ({}).{swept}",
                    cleared.join(", ")
                )
            } else {
                format!(
                    "Windows Recycle Bin emptied on {} - refused on {}.{swept}",
                    cleared.join(", "),
                    refused.join("; ")
                )
            });
        }
        if leftovers.deleted_files > 0 {
            let reason = if refused.is_empty() {
                shell_failure()
            } else {
                refused.join("; ")
            };
            return Ok(format!(
                "Windows Recycle Bin: the shell cleared nothing ({reason}), but{}",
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

fn remaining_entries(dir: &Path, limit: usize) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .take(limit)
                .map(|e| {
                    format!(
                        "{} ({})",
                        e.path().display(),
                        e.metadata()
                            .map(|m| format_bytes(m.len()))
                            .unwrap_or_else(|_| "size unknown".to_string())
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn failure_reason(out: &crate::utils::cmd::CmdOutput) -> String {
    for stream in [out.stderr.trim(), out.stdout.trim()] {
        if !stream.is_empty() {
            return stream.to_string();
        }
    }
    format!(
        "the command exited with code {} without writing any reason - it was suppressed rather than absent",
        out.exit_code
            .map_or_else(|| "unknown".to_string(), |c| c.to_string())
    )
}
