//! Core [`App`] struct, sub-state containers, lifecycle helpers, and export.

use super::archive::split as split_archived;
use super::confirm::ConfirmRequest;
use super::host::{DesktopHost, InertDesktopHost};
pub(crate) use super::scan_state::carry_over;
use super::scan_state::settle_after_restart;
use super::{
    BackgroundEvent, DropGuard, ScanState, TAB_COUNT, TAB_HOME, TAB_SETTINGS, push_bounded_log,
};
use crate::config::{AppConfig, ConfigStatus, SettingId};
use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
use crate::engine::issue::Issue;
use crate::engine::reporter::DiagnosticReporter;
use crate::engine::runner::{DiagnosticEngine, RepairEvent, RepairRunOutcome, ScanEvent};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshotStore};
use crate::modules::windows_updates::REBOOT_PENDING;
use crate::modules::{ModuleStatus, NotChecked};
use crate::safety::audit::{AuditEntry, AuditLogger};
use crate::safety::reg_backup::BackupRecord;
use crate::utils::updater::{UpdateCheckOutcome, UpdateInfo};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Receiver, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

type ModuleStatusRow = (String, String, String, ModuleStatus);
pub const AI_COPIED_FEEDBACK_DURATION: Duration = Duration::from_secs(4);

#[derive(Debug, Default, Clone)]
pub struct ModuleScanProgress {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub percent: u8,
    pub weight: u32,
    pub is_done: bool,
    pub failure: Option<String>,
    pub step: String,
    pub step_since: Option<Instant>,
    pub(super) started_at: Option<Instant>,
    pub(super) duration: Option<Duration>,
}

impl ModuleScanProgress {
    pub(super) fn new(id: String, name: String, icon: String, weight: u32) -> Self {
        Self {
            id,
            name,
            icon,
            weight,
            ..Self::default()
        }
    }
    // Restamp only on step change so repeated progress updates do not mask stalls.
    pub(super) fn set_step(&mut self, step: &str) {
        if self.step != step {
            (self.step, self.step_since) = (step.to_string(), Some(Instant::now()));
        }
    }
    pub(super) fn reset(&mut self) {
        *self = Self::new(
            std::mem::take(&mut self.id),
            std::mem::take(&mut self.name),
            std::mem::take(&mut self.icon),
            self.weight,
        );
    }
    pub fn step_elapsed(&self) -> Option<Duration> {
        (!self.is_done)
            .then_some(self.step_since)
            .flatten()
            .map(|t| t.elapsed())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SafetyFocus {
    #[default]
    Settings,
    Backups,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingInput {
    pub setting_id: SettingId,
    pub setting_name: String,
    pub unit: String,
    pub min_value: u64,
    pub max_value: u64,
    pub buffer: String,
    pub error_msg: Option<String>,
}

/// Snapshot restored when a scan is cancelled or aborted mid-run.
pub(super) struct BeforeScan {
    pub issues: Vec<Issue>,
    pub archived_issues: Vec<Issue>,
    pub module_statuses: Vec<ModuleStatusRow>,
    pub module_progress_list: Vec<ModuleScanProgress>,
    pub not_checked: Vec<NotChecked>,
    pub last_diff: Option<ScanDiff>,
    pub last_repair: Option<(usize, usize)>,
    pub last_simulation: Option<usize>,
}

pub struct ScanSession {
    pub is_scanning: bool,
    pub overall_progress: u8,
    pub started_at: Option<Instant>,
    pub duration: Option<Duration>,
    pub last_timestamp: Option<String>,
    pub module_progress_list: Vec<ModuleScanProgress>,
    pub not_checked: Vec<NotChecked>,
    pub log_messages: VecDeque<String>,
    pub archived_issues: Vec<Issue>,
    pub(super) last_findings: Vec<Issue>,
    pub(super) before_scan: Option<BeforeScan>,
    pub last_diff: Option<ScanDiff>,
    pub snapshot_store: ScanSnapshotStore,
    pub event_rx: Option<Receiver<ScanEvent>>,
}

#[derive(Default)]
pub struct RepairSession {
    pub is_fixing: bool,
    pub current_fix_title: String,
    pub step_since: Option<Instant>,
    pub step_percent: Option<f32>,
    pub fixed_count: usize,
    pub failed_count: usize,
    pub total_to_fix: usize,
    pub last_repair: Option<(usize, usize)>,
    pub last_simulation: Option<usize>,
    pub console_lines: VecDeque<String>,
    pub(super) tally: BTreeMap<String, crate::utils::usage_data::CheckRepairCounts>,
    pub(super) started_at: Option<Instant>,
    pub(super) vss_seconds: Option<u64>,
    pub(super) vss_failed: bool,
    pub(super) remaining_on_cancel: u64,
    pub(super) slowest: Option<(String, String, u64)>,
    pub(super) last_failed: Option<(String, &'static str)>,
    pub(super) cancelled_fix: Option<String>,
    pub event_rx: Option<Receiver<RepairEvent>>,
    pub(super) outcome_rx: Option<oneshot::Receiver<RepairRunOutcome>>,
}

impl RepairSession {
    pub(super) fn reset_for_run(&mut self, total: usize) {
        *self = Self {
            is_fixing: true,
            total_to_fix: total,
            last_repair: self.last_repair,
            last_simulation: self.last_simulation,
            started_at: Some(Instant::now()),
            ..Self::default()
        };
    }
}

pub struct SafetyState {
    pub audit_logger: AuditLogger,
    pub audit_entries: Vec<AuditEntry>,
    pub backup_records: Vec<BackupRecord>,
    pub vss_restore_points: Vec<String>,
    pub selected_backup_index: usize,
    pub restore_points_loading: bool,
    pub(super) restore_points_requested: bool,
    pub is_restoring: bool,
    pub focus: SafetyFocus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ManualUpdateStatus {
    #[default]
    Idle,
    Checking,
    UpdateAvailable,
    UpToDate,
    Failed,
}

#[derive(Default)]
pub struct UpdateState {
    pub deferred_startup_check: bool,
    pub manual_status: ManualUpdateStatus,
}

#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub request: ConfirmRequest,
    pub body: Vec<String>,
}

impl ConfirmModal {
    pub fn new(request: ConfirmRequest) -> Self {
        Self {
            body: request.body(),
            request,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageConsentState {
    pub is_first_start: bool,
    pub updates_checked: bool,
    pub consent_checked: bool,
}

/// Active modal in precedence order: Confirm > CrashReport > UsagePreview > UsageConsent > SettingInput > Help.
#[derive(Debug)]
pub enum ActiveModal<'a> {
    Confirm(&'a ConfirmModal),
    CrashReport(&'a crate::utils::crash_report::Report),
    UsagePreview(&'a str),
    UsageConsent(&'a UsageConsentState),
    SettingInput(&'a SettingInput),
    Help,
}

impl ActiveModal<'_> {
    pub const fn kind(&self) -> ActiveModalKind {
        match self {
            Self::Confirm(_) => ActiveModalKind::Confirm,
            Self::CrashReport(_) => ActiveModalKind::CrashReport,
            Self::UsagePreview(_) => ActiveModalKind::UsagePreview,
            Self::UsageConsent(_) => ActiveModalKind::UsageConsent,
            Self::SettingInput(_) => ActiveModalKind::SettingInput,
            Self::Help => ActiveModalKind::Help,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveModalKind {
    Confirm,
    CrashReport,
    UsagePreview,
    UsageConsent,
    SettingInput,
    Help,
}

#[derive(Default)]
pub(super) struct ModalStack {
    pub(super) confirm: Option<ConfirmModal>,
    pub(super) deferred_confirm: Option<ConfirmRequest>,
    pub(super) crash_report: Option<crate::utils::crash_report::Report>,
    pub(super) usage_preview: Option<String>,
    pub(super) usage_consent: Option<UsageConsentState>,
    pub(super) setting_input: Option<SettingInput>,
    pub(super) help: bool,
}

impl ModalStack {
    pub(super) fn active(&self) -> Option<ActiveModal<'_>> {
        self.confirm
            .as_ref()
            .map(ActiveModal::Confirm)
            .or_else(|| self.crash_report.as_ref().map(ActiveModal::CrashReport))
            .or_else(|| self.usage_preview.as_deref().map(ActiveModal::UsagePreview))
            .or_else(|| self.usage_consent.as_ref().map(ActiveModal::UsageConsent))
            .or_else(|| self.setting_input.as_ref().map(ActiveModal::SettingInput))
            .or(self.help.then_some(ActiveModal::Help))
    }
}

pub struct UsageState {
    pub receiver: Option<crate::utils::usage_data::Receiver>,
    pub account_sid: Option<String>,
    pub last_report: Option<String>,
    pub(super) session: String,
    pub(super) session_since: chrono::DateTime<chrono::Utc>,
}

#[derive(Default)]
pub struct UiOverlays {
    pub(super) focus_search_tick: i32,
    pub crash_offer: Option<super::crash_offer::CrashOffer>,
    pub(super) ai_copied_at: Option<Instant>,
    pub(super) deferred_crash_check: bool,
}

pub struct App {
    pub active_tab: usize,
    pub config: AppConfig,
    pub engine: Arc<DiagnosticEngine>,
    pub issues: Vec<Issue>,
    pub module_statuses: Vec<ModuleStatusRow>,
    pub(super) severity_filter: Option<crate::engine::issue::Severity>,
    pub(super) module_filter: Option<String>,
    pub(super) search_query: String,
    pub(super) selected_filtered_index: usize,
    pub dry_run: bool,
    pub selected_setting_index: usize,
    pub status_message: Option<String>,
    pub exported_report: Option<PathBuf>,
    pub available_update: Option<UpdateInfo>,
    pub scan: ScanSession,
    pub repair: RepairSession,
    pub safety: SafetyState,
    pub update: UpdateState,
    pub usage: UsageState,
    pub overlays: UiOverlays,
    pub(super) modals: ModalStack,
    pub host: Arc<dyn DesktopHost>,
    pub should_quit: bool,
    pub(super) quit_when_repairs_end: bool,
    pub(super) settings_changed_while_busy: bool,
    pub(super) cancel_token: Option<CancellationToken>,
    pub(crate) bg_tx: UnboundedSender<BackgroundEvent>,
    pub(super) bg_rx: UnboundedReceiver<BackgroundEvent>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self::with_host(Arc::new(InertDesktopHost))
    }
    pub fn with_host(host: Arc<dyn DesktopHost>) -> Self {
        Self::build(AppConfig::default(), ConfigStatus::Missing, None, host)
    }
    pub fn from_disk(host: Arc<dyn DesktopHost>) -> Self {
        let (config, status) = AppConfig::load_reporting();
        Self::opening(config, status, ScanState::load(), host)
    }
    pub(super) fn opening(
        config: AppConfig,
        status: ConfigStatus,
        saved: Option<ScanState>,
        host: Arc<dyn DesktopHost>,
    ) -> Self {
        Self::opening_for_account(
            config,
            status,
            saved,
            host,
            crate::utils::admin::current_user_sid(),
        )
    }
    pub(super) fn opening_for_account(
        config: AppConfig,
        status: ConfigStatus,
        saved: Option<ScanState>,
        host: Arc<dyn DesktopHost>,
        account_sid: Option<String>,
    ) -> Self {
        let first_start = status == ConfigStatus::Missing && saved.is_none();
        let loaded = status == ConfigStatus::Loaded;
        let mut app = Self::build(config, status, saved, host);
        app.usage.account_sid = account_sid;
        if first_start {
            app.open_first_start_modal();
        } else if loaded
            && app.offers_usage_data()
            && app
                .config
                .needs_account_usage_consent(app.usage.account_sid.as_deref())
        {
            app.open_account_usage_prompt();
        }
        app
    }
    pub(super) fn build(
        config: AppConfig,
        config_status: ConfigStatus,
        saved: Option<ScanState>,
        host: Arc<dyn DesktopHost>,
    ) -> Self {
        let audit_logger = host.audit_logger();
        let engine = Arc::new(host.build_engine(&config, audit_logger.clone()));
        let (audit_entries, backup_records, snapshot_store) = (
            audit_logger.recent_history(),
            host.list_backups(),
            host.snapshot_store(),
        );
        let (bg_tx, bg_rx) = tokio::sync::mpsc::unbounded_channel();
        let (module_progress_list, mut module_statuses) = Self::module_lists(&engine);
        let (mut issues, mut archived_issues, mut not_checked) =
            (Vec::new(), Vec::new(), Vec::new());
        let (mut duration, mut last_timestamp) = (None, None);
        let mut init_msg = "WinMedic initialised. Ready to diagnose.".to_string();

        if let Some(mut s) = saved {
            let rebooted = super::scan_state::restarted_since(
                &s,
                super::scan_state::current_boot_id(),
                super::scan_state::current_boot_time(),
            );
            let mut all = std::mem::take(&mut s.issues);
            all.append(&mut s.archived_issues);
            if rebooted {
                settle_after_restart(&mut all);
            }
            (issues, archived_issues) = split_archived(all, &config.archived_findings);
            init_msg = format!(
                "Showing the scan from {}: health {} / 100",
                s.timestamp,
                DiagnosticEngine::calculate_health_score(&issues)
            );
            module_statuses = Self::reconcile_module_statuses(&module_statuses, &s.module_statuses);
            (not_checked, duration, last_timestamp) = (
                s.not_checked,
                s.scan_duration_secs.map(Duration::from_secs),
                Some(s.timestamp),
            );
        }

        let now = chrono::Utc::now();
        let mut app = Self {
            active_tab: TAB_HOME,
            config,
            engine,
            issues,
            module_statuses,
            severity_filter: None,
            module_filter: None,
            search_query: String::new(),
            selected_filtered_index: 0,
            dry_run: false,
            selected_setting_index: 0,
            exported_report: None,
            available_update: None,
            status_message: Some(
                config_status
                    .warning()
                    .unwrap_or_else(|| "Ready".to_string()),
            ),
            scan: ScanSession {
                is_scanning: false,
                overall_progress: 0,
                started_at: None,
                duration,
                last_timestamp,
                module_progress_list,
                not_checked,
                log_messages: VecDeque::from([init_msg]),
                archived_issues,
                last_findings: Vec::new(),
                before_scan: None,
                last_diff: None,
                snapshot_store,
                event_rx: None,
            },
            repair: RepairSession {
                console_lines: VecDeque::from([String::from("Repair centre ready.")]),
                ..RepairSession::default()
            },
            safety: SafetyState {
                audit_logger,
                audit_entries,
                backup_records,
                vss_restore_points: Vec::new(),
                selected_backup_index: 0,
                restore_points_loading: false,
                restore_points_requested: false,
                is_restoring: false,
                focus: SafetyFocus::default(),
            },
            update: UpdateState::default(),
            usage: UsageState {
                receiver: crate::utils::usage_data::RECEIVER,
                account_sid: crate::utils::admin::current_user_sid(),
                last_report: None,
                session: crate::utils::usage_data::new_session(now),
                session_since: now,
            },
            overlays: UiOverlays::default(),
            modals: ModalStack::default(),
            host,
            should_quit: false,
            quit_when_repairs_end: false,
            settings_changed_while_busy: false,
            cancel_token: None,
            bg_tx,
            bg_rx,
        };
        app.recount_module_statuses();
        app
    }

    pub(super) fn persist_config(&self) -> Option<String> {
        self.host
            .persistence_enabled()
            .then(|| self.host.save_config(&self.config).err())
            .flatten()
    }
    pub fn disable_persistence(&mut self) {
        self.host.disable_persistence();
        self.scan.snapshot_store = ScanSnapshotStore::inert();
    }
    pub(super) fn rebuild_engine(&mut self) {
        self.engine = Arc::new(
            self.host
                .build_engine(&self.config, self.safety.audit_logger.clone()),
        );
    }
    pub(super) fn catch_up_on_settings(&mut self) {
        if std::mem::take(&mut self.settings_changed_while_busy) {
            self.rebuild_engine();
        }
    }

    /// Defer network I/O until the first-start modal closes or opt-in is enabled.
    pub fn start_update_check(&mut self) {
        if self.is_first_start_modal_open() {
            self.update.deferred_startup_check = true;
        } else if self.config.check_for_updates {
            self.spawn_update_check(false);
        }
    }
    pub fn check_for_updates_now(&mut self) {
        if self.update.manual_status != ManualUpdateStatus::Checking {
            self.spawn_update_check(true);
        }
    }
    fn spawn_update_check(&mut self, manual: bool) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if manual {
            self.update.manual_status = ManualUpdateStatus::Checking;
            self.status_message = Some("Checking for updates...".to_string());
        }
        let (tx, pre, host) = (
            self.bg_tx.clone(),
            self.config.check_for_prereleases,
            Arc::clone(&self.host),
        );
        handle.spawn(async move {
            let guard_tx = tx.clone();
            let guard = DropGuard::new(move || {
                let _ = guard_tx.send(BackgroundEvent::UpdateChecked {
                    manual,
                    outcome: UpdateCheckOutcome::Failed,
                });
            });
            let outcome = host.check_for_update(pre).await;
            let _ = tx.send(BackgroundEvent::UpdateChecked { manual, outcome });
            guard.disarm();
        });
    }

    pub fn clean_up_legacy_registrations(&mut self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (host, tx) = (Arc::clone(&self.host), self.bg_tx.clone());
        handle.spawn_blocking(move || {
            let _ = tx.send(BackgroundEvent::LegacyRegistrationsRemoved(
                host.clean_up_legacy_registrations(),
            ));
        });
    }
    pub(super) fn finish_legacy_clean_up(&mut self, result: Result<bool, String>) {
        let news = match result {
            Ok(false) => return,
            Ok(true) => "Removed the background scan of an earlier version. WinMedic now runs only while its window is open.".to_string(),
            Err(e) => format!("The background scan of an earlier version could not be removed: {e}"),
        };
        self.status_message = Some(match self.status_message.take() {
            Some(old) if old != "Ready" => format!("{old} {news}"),
            _ => news,
        });
    }

    pub fn repairs_waiting_for_restart(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| repair_waits_for_restart(i))
            .count()
    }
    pub fn restart_pending(&self) -> bool {
        self.issues.iter().any(waits_for_restart)
    }
    pub fn show_reboot_notice(&mut self) {
        if self.pending_confirm().is_some() || self.is_busy() {
            return;
        }
        let issues: Vec<String> = self
            .issues
            .iter()
            .filter(|i| waits_for_restart(i))
            .map(|i| i.title.clone())
            .collect();
        if !issues.is_empty() {
            self.open_confirm(ConfirmRequest::RestartRequired { issues });
        }
    }
    pub(super) fn module_lists(
        engine: &DiagnosticEngine,
    ) -> (Vec<ModuleScanProgress>, Vec<ModuleStatusRow>) {
        engine
            .modules()
            .iter()
            .map(|m| {
                let (id, name, icon) = (
                    m.id().to_string(),
                    m.name().to_string(),
                    m.icon().to_string(),
                );
                (
                    ModuleScanProgress::new(
                        id.clone(),
                        name.clone(),
                        icon.clone(),
                        m.scan_weight(),
                    ),
                    (id, name, icon, ModuleStatus::Idle),
                )
            })
            .unzip()
    }
    pub fn health_score(&self) -> u8 {
        DiagnosticEngine::calculate_health_score(&self.issues)
    }
    pub fn has_scanned(&self) -> bool {
        self.scan.duration.is_some()
            || self.scan.last_timestamp.is_some()
            || !self.issues.is_empty()
    }
    pub fn scan_elapsed(&self) -> Option<Duration> {
        self.scan
            .started_at
            .map(|s| s.elapsed())
            .or(self.scan.duration)
    }
    pub fn repair_step_elapsed(&self) -> Option<Duration> {
        self.repair
            .step_since
            .filter(|_| self.repair.is_fixing)
            .map(|s| s.elapsed())
    }
    pub fn repair_step_remaining(&self) -> Option<Duration> {
        time_left(self.repair_step_elapsed()?, self.repair.step_percent?)
    }
    pub fn repair_fraction(&self) -> f32 {
        let done = (self.repair.fixed_count + self.repair.failed_count) as f32;
        ((done + self.repair.step_percent.unwrap_or(0.0) / 100.0)
            / self.repair.total_to_fix.max(1) as f32)
            .clamp(0.0, 1.0)
    }
    pub fn is_busy(&self) -> bool {
        self.scan.is_scanning || self.repair.is_fixing || self.safety.is_restoring
    }
    pub fn is_mutating(&self) -> bool {
        self.repair.is_fixing || self.safety.is_restoring
    }
    pub fn active_modal(&self) -> Option<ActiveModal<'_>> {
        self.modals.active()
    }
    pub fn active_modal_kind(&self) -> Option<ActiveModalKind> {
        self.modals.active().map(|m| m.kind())
    }
    pub fn dialog_open(&self) -> bool {
        self.modals.active().is_some()
    }
    pub fn open_help(&mut self) {
        self.modals.help = true;
    }
    pub fn close_help(&mut self) {
        self.modals.help = false;
    }
    pub fn next_tab(&mut self) {
        self.goto_tab((self.active_tab + 1) % TAB_COUNT);
    }
    pub fn prev_tab(&mut self) {
        self.goto_tab((self.active_tab + TAB_COUNT - 1) % TAB_COUNT);
    }
    pub fn goto_tab(&mut self, index: usize) {
        if index < TAB_COUNT {
            self.active_tab = index;
            if index == TAB_SETTINGS {
                self.load_safety_data();
            }
        }
    }
    pub fn push_scan_log(&mut self, msg: impl Into<String>) {
        push_bounded_log(&mut self.scan.log_messages, msg);
    }
    pub fn push_repair_log(&mut self, line: impl Into<String>) {
        push_bounded_log(&mut self.repair.console_lines, line);
    }
    fn not_checked_notes(&self) -> Vec<String> {
        self.scan
            .not_checked
            .iter()
            .map(|n| n.note.clone())
            .collect()
    }
    fn scan_started(&self) -> Option<String> {
        let ended = chrono::NaiveDateTime::parse_from_str(
            self.scan.last_timestamp.as_deref()?,
            "%Y-%m-%d %H:%M:%S",
        )
        .ok()?;
        let took = chrono::TimeDelta::from_std(self.scan.duration.unwrap_or_default()).ok()?;
        Some(
            (ended - took - chrono::TimeDelta::seconds(1))
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
        )
    }
    pub fn export_report_with_notice(&mut self) {
        self.status_message = Some(match self.export_report() {
            Ok(path) => {
                let notice = format!("Report saved: {}", path.display());
                self.exported_report = Some(path);
                notice
            }
            Err(err) => err,
        });
    }
    pub fn report_in_status(&self) -> Option<&Path> {
        self.exported_report.as_deref().filter(|p| {
            self.status_message.as_deref()
                == Some(format!("Report saved: {}", p.display()).as_str())
        })
    }
    pub fn export_report(&mut self) -> Result<PathBuf, String> {
        if self.is_busy() {
            return Err(
                "Report export is not available while an operation is running.".to_string(),
            );
        }
        let path = self.host.reports_dir().join(format!(
            "winmedic_report_{}.html",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        ));
        self.safety.audit_entries = self.safety.audit_logger.recent_history();
        let entries = self.scan_started().map_or_else(Vec::new, |s| {
            DiagnosticReporter::audit_since(&self.safety.audit_logger.history_since(&s), &s)
        });
        DiagnosticReporter::save_report_with_diff(
            &path,
            &self.issues,
            self.health_score(),
            &entries,
            self.scan.archived_issues.len(),
            &self.not_checked_notes(),
            self.scan.last_diff.as_ref(),
        )
        .map(|_| path)
        .map_err(|e| format!("Export failed: {e}"))
    }
    pub fn is_ai_copied(&self) -> bool {
        self.overlays
            .ai_copied_at
            .is_some_and(|at| at.elapsed() < AI_COPIED_FEEDBACK_DURATION)
    }
    pub fn copy_for_ai(&mut self) -> Result<(), String> {
        self.copy_for_ai_with(&AiPromptContext::for_this_pc())
            .map(|_| ())
    }
    pub fn copy_for_ai_with(&mut self, ctx: &AiPromptContext) -> Result<String, String> {
        let err = if self.is_busy() {
            Some("Copy for AI is not available while an operation is running.")
        } else if !self.has_scanned() {
            Some("Run a scan first before copying a summary for AI.")
        } else {
            None
        };
        if let Some(msg) = err {
            self.status_message = Some(msg.into());
            return Err(msg.into());
        }
        let notes = self.not_checked_notes();
        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &self.issues,
                health_score: self.health_score(),
                scan_diff: self.scan.last_diff.as_ref(),
                not_checked: &notes,
                archived_count: self.scan.archived_issues.len(),
            },
            ctx,
        );
        match self.host.copy_to_clipboard(&prompt) {
            Ok(()) => {
                self.overlays.ai_copied_at = Some(Instant::now());
                self.status_message =
                    Some("Copied redacted diagnostic summary for AI to clipboard.".into());
                Ok(prompt)
            }
            Err(e) => {
                self.overlays.ai_copied_at = None;
                let msg = format!("Could not copy for AI: {e}");
                self.status_message = Some(msg.clone());
                Err(msg)
            }
        }
    }
}

fn time_left(elapsed: Duration, percent: f32) -> Option<Duration> {
    if percent >= 100.0 {
        return Some(Duration::ZERO);
    }
    if percent < 1.0 {
        return None;
    }
    let left = elapsed.as_secs_f64() * (100.0 - f64::from(percent)) / f64::from(percent);
    (left <= 7200.0).then(|| Duration::from_secs_f64(left.round()))
}

pub(crate) fn waits_for_restart(issue: &Issue) -> bool {
    issue.is_reboot_pending || (issue.id == REBOOT_PENDING && !issue.is_fixed)
}
pub(crate) fn repair_waits_for_restart(issue: &Issue) -> bool {
    issue.is_reboot_pending && issue.id != REBOOT_PENDING
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
