//! The [`App`] struct itself: construction, log buffers and report
//! export. Behaviour that belongs to a specific feature lives in the sibling
//! modules listed in [`crate::app`].

use super::{
    BackgroundEvent, DropGuard, ScanState, TAB_COUNT, TAB_HOME, TAB_SETTINGS, push_bounded_log,
};
use crate::config::{AppConfig, ConfigStatus, SettingId};
use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
use crate::engine::issue::{Issue, Severity};
use crate::engine::reporter::DiagnosticReporter;
use crate::engine::runner::{DiagnosticEngine, RepairEvent, ScanEvent};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshotStore};
use crate::modules::clock_restart::RESTART_OVERDUE;
use crate::modules::windows_updates::REBOOT_PENDING;
use crate::modules::{ModuleStatus, NotChecked};
use crate::safety::audit::{AuditEntry, AuditLogger};
use crate::safety::reg_backup::{BackupRecord, RegBackupManager};
use crate::utils::updater::{UpdateCheckOutcome, UpdateInfo};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{Receiver, UnboundedReceiver, UnboundedSender};
use tokio_util::sync::CancellationToken;

use super::archive::split as split_archived;
use super::confirm::{ConfirmRequest, SystemActions};

/// One module's dashboard row: id, name, icon and status.
type ModuleStatusRow = (String, String, String, ModuleStatus);

/// One diagnostic module's live state during a scan.
///
/// The engine runs every module in parallel, so "what is happening right now"
/// is a question with seven simultaneous answers. The scanner used to keep one
/// shared step line for all of them, which meant it showed whichever module
/// reported last — and a module sitting on a slow DISM call reported nothing at
/// all, so it silently lost the line to its faster neighbours and looked wedged
/// at 10%. Every module now carries its own answer.
#[derive(Debug, Clone)]
pub struct ModuleScanProgress {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub percent: u8,
    /// How much this bar counts in the overall one
    /// ([`DiagnosticModule::scan_weight`](crate::modules::DiagnosticModule::scan_weight)).
    pub weight: u32,
    /// Set once the module has finished, successfully or not.
    pub is_done: bool,
    /// Why the module failed, when it did.
    pub failure: Option<String>,
    /// What the module last reported it was doing.
    pub step: String,
    /// When [`Self::step`] last *changed*. A step that takes two minutes has
    /// nothing else to show for itself, so how long it has been running is the
    /// difference between "working" and "hung".
    pub step_since: Option<Instant>,
    /// When this module started during the current scan.
    pub(super) started_at: Option<Instant>,
    /// How long this module took in the last scan, once finished.
    pub(super) duration: Option<Duration>,
}

impl ModuleScanProgress {
    pub(super) fn new(id: String, name: String, icon: String, weight: u32) -> Self {
        Self {
            id,
            name,
            icon,
            percent: 0,
            weight,
            is_done: false,
            failure: None,
            step: String::new(),
            step_since: None,
            started_at: None,
            duration: None,
        }
    }

    /// Record what the module is doing now, restamping the clock only when the
    /// step actually changed — a module repeating itself has not made progress,
    /// and resetting the timer for it would hide exactly the stall worth seeing.
    pub(super) fn set_step(&mut self, step: &str) {
        if self.step != step {
            self.step = step.to_string();
            self.step_since = Some(Instant::now());
        }
    }

    pub(super) fn reset(&mut self) {
        self.percent = 0;
        self.is_done = false;
        self.failure = None;
        self.step = String::new();
        self.step_since = None;
        self.started_at = None;
        self.duration = None;
    }

    /// How long the current step has been running, while it still is.
    pub fn step_elapsed(&self) -> Option<Duration> {
        if self.is_done {
            return None;
        }
        self.step_since.map(|since| since.elapsed())
    }
}

/// Which of the two lists on the Settings tab currently owns `↑`/`↓`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SafetyFocus {
    /// The configuration list. What the tab opens on.
    #[default]
    Settings,
    /// The registry backup list, so `↑`/`↓` picks the target of `[U]`.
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

/// The result of the last complete scan as it stood when a new scan
/// started: the findings shown and archived, each check's badge and the
/// score.
///
/// A scan clears them to fill them again. One that is cancelled has run
/// only some of the checks, and what it gathered is no result: shown, it
/// read "Your PC is in good shape" over the checks that never ran, and
/// saved, it replaced the last complete scan. A cancelled scan puts this
/// back instead.
/// How long the calm "Copied for AI" feedback state stays visible before
/// returning to "Copy for AI".
pub const AI_COPIED_FEEDBACK_DURATION: Duration = Duration::from_secs(4);

pub(super) struct BeforeScan {
    pub issues: Vec<Issue>,
    pub archived_issues: Vec<Issue>,
    pub module_statuses: Vec<(String, String, String, ModuleStatus)>,
    pub module_progress_list: Vec<ModuleScanProgress>,
    pub not_checked: Vec<NotChecked>,
    pub health_score: u8,
    pub last_diff: Option<ScanDiff>,
    pub last_repair: Option<(usize, usize)>,
    pub last_simulation: Option<usize>,
}

/// Live scan state, findings archive, and background-poll cache.
pub struct ScanSession {
    pub is_scanning: bool,
    pub overall_progress: u8,
    /// When the running scan started. Cleared once it ends, so the readout
    /// stops rather than counting up forever under "DIAGNOSTICS COMPLETE".
    pub started_at: Option<Instant>,
    /// How long the last completed scan took.
    pub duration: Option<Duration>,
    /// Exact timestamp when the last scan was performed.
    pub last_timestamp: Option<String>,
    pub module_progress_list: Vec<ModuleScanProgress>,
    /// What the scan on screen left unchecked in checks that finished, see
    /// [`crate::modules::DiagnosticModule::not_checked`].
    pub not_checked: Vec<NotChecked>,
    pub log_messages: VecDeque<String>,
    /// The findings of the last scan the user archived, kept so that one
    /// brought back in Settings is shown at once.
    pub archived_issues: Vec<Issue>,
    /// The findings shown and archived when the running scan started, for
    /// what was decided against them; see [`carry_over`].
    pub(super) last_findings: Vec<Issue>,
    /// What the running scan took off the screen, for a scan that is
    /// cancelled; see [`BeforeScan`].
    pub(super) before_scan: Option<BeforeScan>,
    pub health_score: u8,
    /// Delta between the previous completed scan snapshot and the latest scan.
    pub last_diff: Option<ScanDiff>,
    /// Inert-by-default persistence seam for `last_scan_snapshot.json`; wired
    /// to [`ScanSnapshotStore::real`] only in [`App::enable_real_system_actions`].
    pub snapshot_store: ScanSnapshotStore,
    /// Cached `(modified, len)` of `last_scan.json` so background polling does
    /// not re-read/parse unchanged JSON on every tick.
    pub(super) external_file_stamp: Option<(std::time::SystemTime, u64)>,
    /// True while an async `last_scan.json` check is already in flight.
    pub(super) external_poll_in_flight: bool,
    pub event_rx: Option<Receiver<ScanEvent>>,
}

/// Live repair / simulation run progress and output log.
pub struct RepairSession {
    pub is_fixing: bool,
    pub current_fix_title: String,
    /// When the running step of the repair run began: the restore point,
    /// then each repair. DISM runs for many minutes with nothing else to show,
    /// so how long it has been at it is what tells working from hung.
    pub step_since: Option<Instant>,
    /// How far the running step's tool says it got, when it says.
    pub step_percent: Option<f32>,
    pub fixed_count: usize,
    pub failed_count: usize,
    pub total_to_fix: usize,
    /// How the last real repair run of this session ended: repaired, failed.
    /// The counts above are the running run's, a simulation's too.
    pub last_repair: Option<(usize, usize)>,
    /// How many repairs the last simulation planned.
    pub last_simulation: Option<usize>,
    pub console_lines: VecDeque<String>,
    /// What the repair run under way repaired, failed at, or cancelled, per check.
    pub(super) tally:
        std::collections::BTreeMap<String, crate::utils::usage_data::CheckRepairCounts>,
    /// When the current repair run started, for its total duration.
    pub(super) started_at: Option<Instant>,
    /// When the current issue's repair started (not reset on sub-steps).
    pub(super) fix_started_at: Option<Instant>,
    /// When the pre-repair restore point step started.
    pub(super) vss_started_at: Option<Instant>,
    /// How many seconds the pre-repair restore point took, when it ran.
    pub(super) vss_seconds: Option<u64>,
    /// True when the repair run stopped because Windows created no restore point.
    pub(super) vss_failed: bool,
    /// How many selected repairs were never attempted because the run was cancelled.
    pub(super) remaining_on_cancel: u64,
    /// Slowest repair step of the current run: `(module_id, fix_kind, seconds)`.
    pub(super) slowest: Option<(String, &'static str, u64)>,
    /// Last failed repair of the current run: `(fix_kind, failure_reason_kind)`.
    pub(super) last_failed: Option<(&'static str, &'static str)>,
    /// Built-in fix kind of a repair cancelled mid-flight, if any.
    pub(super) cancelled_fix: Option<&'static str>,
    pub event_rx: Option<Receiver<RepairEvent>>,
}

/// Safety surface state: audit log, registry backups, restore points, rollback.
pub struct SafetyState {
    pub audit_logger: AuditLogger,
    pub audit_entries: Vec<AuditEntry>,
    pub backup_records: Vec<BackupRecord>,
    pub vss_restore_points: Vec<String>,
    pub selected_backup_index: usize,
    pub restore_points_loading: bool,
    pub(super) restore_points_requested: bool,
    pub is_restoring: bool,
    /// Which list on the Settings tab the arrow keys drive.
    pub focus: SafetyFocus,
}

/// Status of the user-triggered "Check for updates" action in Settings > General.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ManualUpdateStatus {
    #[default]
    Idle,
    Checking,
    UpdateAvailable,
    UpToDate,
    Failed,
}

/// In-place update download and deferred-restart state.
#[derive(Default)]
pub struct UpdateState {
    /// The step the running update is at, for the banner: the status line
    /// shows it too, until the next message takes its place.
    pub step: Option<String>,
    /// How much of the running update's binary has arrived, and of how much
    /// (0 when the release does not say). `None` before the first bytes.
    pub download: Option<(u64, u64)>,
    /// The installed update to restart into, once no scan, repair or restore
    /// is running.
    pub restart_into: Option<std::path::PathBuf>,
    /// True when the desktop front end requested the startup GitHub update
    /// check while the first-start modal was still open, deferring the network
    /// call until the user confirms `Continue`.
    pub deferred_startup_check: bool,
    /// Progress/result of a manual update check from Settings > General.
    pub manual_status: ManualUpdateStatus,
}

/// Anonymous usage reporting opt-in, first-start modal state, preview, and session identifier.
pub struct UsageState {
    /// The compact first-start / usage-consent modal on screen ([`super::usage`]).
    pub question: bool,
    /// `true` when opened on a first start (shows both automatic update checks
    /// and usage data); `false` when opened later from Settings > General
    /// (shows usage data only).
    pub is_first_start: bool,
    /// Checkbox state for "Automatically check for updates (Recommended)"
    /// inside the first-start modal. Starts `true` when opened.
    pub updates_checked: bool,
    /// Checkbox state inside the `UsageConsent` modal. Starts `false` on a
    /// first start and `true` when the user switched the setting on;
    /// `config.share_usage_data` changes only once they click `Continue`.
    pub consent_checked: bool,
    /// Where usage reports go. `None` in a build without a receiver, which
    /// neither asks nor offers the setting nor sends.
    pub receiver: Option<crate::utils::usage_data::Receiver>,
    /// "Show what is sent", on screen: the report as text.
    pub preview: Option<String>,
    /// The last report handed to the sender, as it went out.
    pub last_report: Option<String>,
    /// The number this start's reports carry
    /// ([`crate::utils::usage_data::new_session`]); the next start has another.
    pub(super) session: String,
    /// When that number was made. After a day it is replaced: the receiver
    /// drops reports whose number is older than a week, and a window left
    /// open that long would report into nothing.
    pub(super) session_since: chrono::DateTime<chrono::Utc>,
}

/// Ephemeral UI overlays, modal state, and one-shot focus requests.
#[derive(Default)]
pub struct UiOverlays {
    /// A one-shot request from the `/` binding: put the caret in the triage
    /// search box.
    pub focus_search: bool,
    pub setting_input: Option<SettingInput>,
    pub show_help: bool,
    /// WinMedic's newest crash since the last start, in a banner until the
    /// user sends or dismisses it.
    pub crash_offer: Option<super::crash_offer::CrashOffer>,
    /// The report on screen before it is sent.
    pub crash_report: Option<crate::utils::crash_report::Report>,
    /// Confirmation request that arrived while another confirmation modal was
    /// already open (e.g. `RestorePointMissing` arriving during
    /// `UpdateAvailable`); promoted once the active modal closes.
    pub(super) deferred_confirm: Option<ConfirmRequest>,
    /// Precomputed body lines for [`ConfirmRequest::Remove`] so the modal does
    /// not run Win32/FS calls on every GUI frame.
    pub(super) cached_remove_body: Option<Vec<String>>,
    /// Timestamp when "Copy for AI" last succeeded, used for calm temporary
    /// "Copied for AI" UI feedback.
    pub ai_copied_at: Option<Instant>,
    /// True when the startup crash check was requested while the first-start
    /// modal was still open, deferring the check (and its `config.json` save)
    /// until the user finishes the first-start modal.
    pub deferred_crash_check: bool,
}

/// Serializes background `schtasks.exe` syncs for `WinMedicHelper` so rapid
/// toggles never race each other or let a stale failure revert `config.helper_enabled`.
#[derive(Default)]
pub(super) struct HelperSyncState {
    pub(super) seq: u64,
    pub(super) in_flight: bool,
    pub(super) pending: Option<(crate::config::SettingId, bool, u32, String)>,
}

pub struct App {
    pub active_tab: usize,
    pub config: AppConfig,
    pub engine: Arc<DiagnosticEngine>,

    /// The findings shown. Archived ones are sorted out as they come in, see
    /// [`crate::app::archive`].
    pub issues: Vec<Issue>,
    pub module_statuses: Vec<(String, String, String, ModuleStatus)>,

    // Issue Filtering & Search
    pub severity_filter: Option<Severity>,
    pub module_filter: Option<String>,
    pub search_query: String,
    pub selected_filtered_index: usize,

    /// Simulate repairs instead of executing them.
    pub dry_run: bool,
    pub selected_setting_index: usize,
    pub status_message: Option<String>,
    pub pending_confirm: Option<ConfirmRequest>,
    pub available_update: Option<UpdateInfo>,
    /// True from the moment the user accepts an update until the download has
    /// either been installed or given up on.
    pub is_updating: bool,

    // Cohesive domain sub-states
    pub scan: ScanSession,
    pub repair: RepairSession,
    pub safety: SafetyState,
    pub update: UpdateState,
    pub usage: UsageState,
    pub overlays: UiOverlays,

    /// What this app is allowed to do to the machine it runs on: browser
    /// windows, UAC prompts, restore points.
    ///
    /// Inert unless the caller opts in through
    /// [`App::enable_real_system_actions`], which only the desktop front end
    /// does — see [`SystemActions`].
    pub system_actions: SystemActions,
    pub should_quit: bool,
    /// Set by [`App::request_quit`] while repairs/mutating operations run: the
    /// window closes once they have ended.
    pub(super) quit_when_repairs_end: bool,
    /// A setting was changed while a scan or repair ran; the engine is
    /// rebuilt with it when the run ends. See [`App::catch_up_on_settings`].
    pub(super) settings_changed_while_busy: bool,

    /// Cancels whichever scan or repair run is currently active.
    pub(super) cancel_token: Option<CancellationToken>,
    pub(super) helper_sync: HelperSyncState,
    pub(crate) bg_tx: UnboundedSender<BackgroundEvent>,
    pub(super) bg_rx: UnboundedReceiver<BackgroundEvent>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    /// An app that reads nothing from `%ProgramData%`: the default settings, no
    /// saved scan, no registry backups listed. What every test builds; the
    /// window builds [`Self::from_disk`].
    ///
    /// It used to read the developer's own config.json, move it aside if it
    /// did not parse, and load their last scan into every test.
    pub fn new() -> Self {
        Self::build(AppConfig::default(), ConfigStatus::Missing, None, false)
    }

    /// The app the window runs: the user's settings, their last scan and
    /// their registry backups. A first start opens directly in Easy mode with
    /// the compact usage-consent modal when a receiver is configured.
    pub fn from_disk() -> Self {
        let (config, config_status) = AppConfig::load_reporting();
        Self::opening(config, config_status, ScanState::load(), true)
    }

    /// [`Self::build`], opening the compact first-start modal once on a first
    /// start (`ConfigStatus::Missing` and no saved scan).
    pub(super) fn opening(
        config: AppConfig,
        config_status: ConfigStatus,
        saved: Option<ScanState>,
        list_backups: bool,
    ) -> Self {
        let first_start = config_status == ConfigStatus::Missing && saved.is_none();
        let mut app = Self::build(config, config_status, saved, list_backups);
        if first_start {
            app.open_first_start_modal();
        }
        app
    }

    pub(super) fn build(
        config: AppConfig,
        config_status: ConfigStatus,
        saved: Option<ScanState>,
        list_backups: bool,
    ) -> Self {
        let system_actions = SystemActions::default();
        let audit_logger = AuditLogger::inert();
        let engine = Arc::new(
            DiagnosticEngine::new(&config)
                .with_restore_points(system_actions.restore_point)
                .with_audit_log(audit_logger.clone()),
        );
        let audit_entries = audit_logger.recent_history();
        let backup_records = if list_backups {
            RegBackupManager::new().list_backups()
        } else {
            Vec::new()
        };
        let (bg_tx, bg_rx) = tokio::sync::mpsc::unbounded_channel();

        let (module_progress_list, default_module_statuses) = Self::module_lists(&engine);
        let not_checked = saved
            .as_ref()
            .map(|saved| saved.not_checked.clone())
            .unwrap_or_default();
        let (
            saved_issues,
            archived_issues,
            saved_health,
            module_statuses,
            saved_duration,
            saved_timestamp,
            init_msg,
        ) = if let Some(mut saved) = saved {
            let rebooted = super::scan_state::restarted_since(
                &saved,
                super::scan_state::current_boot_id(),
                super::scan_state::current_boot_time(),
            );
            let mut all = std::mem::take(&mut saved.issues);
            all.append(&mut saved.archived_issues);
            if rebooted {
                settle_after_restart(&mut all);
            }
            let (shown, archived) = split_archived(all, &config.archived_findings);
            let health = DiagnosticEngine::calculate_health_score(&shown);
            let open_count = shown.iter().filter(|i| !i.is_fixed).count();
            let msg = format!(
                "WinMedic initialised. Loaded previous scan from {} ({} open issues, health: {}/100).",
                saved.timestamp, open_count, health
            );

            let reconciled_statuses =
                Self::reconcile_module_statuses(&default_module_statuses, &saved.module_statuses);

            (
                shown,
                archived,
                health,
                reconciled_statuses,
                saved.scan_duration_secs.map(Duration::from_secs),
                Some(saved.timestamp),
                msg,
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                100,
                default_module_statuses,
                None,
                None,
                "WinMedic initialised. Ready to diagnose.".to_string(),
            )
        };

        let now = chrono::Utc::now();
        let mut app = Self {
            active_tab: TAB_HOME,
            config,
            engine,
            issues: saved_issues,
            module_statuses,
            severity_filter: None,
            module_filter: None,
            search_query: String::new(),
            selected_filtered_index: 0,
            dry_run: false,
            selected_setting_index: 0,
            // A corrupt config file is the one startup condition worth
            // interrupting the user's first glance for: their saved settings
            // are not in effect and the defaults silently re-enable things
            // they may have deliberately switched off.
            status_message: Some(
                config_status
                    .warning()
                    .unwrap_or_else(|| "Ready".to_string()),
            ),
            pending_confirm: None,
            available_update: None,
            is_updating: false,
            scan: ScanSession {
                is_scanning: false,
                overall_progress: 0,
                started_at: None,
                duration: saved_duration,
                last_timestamp: saved_timestamp,
                module_progress_list,
                not_checked,
                log_messages: VecDeque::from([init_msg]),
                archived_issues,
                last_findings: Vec::new(),
                before_scan: None,
                health_score: saved_health,
                last_diff: None,
                snapshot_store: ScanSnapshotStore::inert(),
                external_file_stamp: None,
                external_poll_in_flight: false,
                event_rx: None,
            },
            repair: RepairSession {
                is_fixing: false,
                current_fix_title: String::new(),
                step_since: None,
                step_percent: None,
                fixed_count: 0,
                failed_count: 0,
                total_to_fix: 0,
                last_repair: None,
                last_simulation: None,
                console_lines: VecDeque::from([String::from("Repair centre ready.")]),
                tally: std::collections::BTreeMap::new(),
                started_at: None,
                fix_started_at: None,
                vss_started_at: None,
                vss_seconds: None,
                vss_failed: false,
                remaining_on_cancel: 0,
                slowest: None,
                last_failed: None,
                cancelled_fix: None,
                event_rx: None,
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
                question: false,
                is_first_start: false,
                updates_checked: true,
                consent_checked: false,
                receiver: crate::utils::usage_data::RECEIVER,
                preview: None,
                last_report: None,
                session: crate::utils::usage_data::new_session(now),
                session_since: now,
            },
            overlays: UiOverlays::default(),
            system_actions,
            should_quit: false,
            quit_when_repairs_end: false,
            settings_changed_while_busy: false,
            cancel_token: None,
            helper_sync: HelperSyncState::default(),
            bg_tx,
            bg_rx,
        };
        // The badges were counted when the scan was saved; something may
        // have been archived or brought back since.
        app.recount_module_statuses();
        app
    }

    /// Hand this app the real machine.
    ///
    /// [`App::new`] builds an app that cannot touch it: confirming a dialog
    /// opens no browser and raises no UAC prompt, a repair run asks Windows
    /// for no restore point, and nothing is written to the audit log. That
    /// default is what keeps `cargo test` — which builds dozens of `App`s —
    /// off the developer's own desktop. The desktop front end is the one
    /// caller that wants the real thing, so it is the one caller that opts in.
    ///
    /// The engine is rebuilt because it reads
    /// [`SystemActions::restore_point`] and the audit log at construction
    /// time.
    pub fn enable_real_system_actions(&mut self) {
        self.system_actions = SystemActions::real();
        self.scan.snapshot_store = ScanSnapshotStore::real();
        self.safety.audit_logger = AuditLogger::real();
        self.safety.backup_records = (self.system_actions.list_backups)();
        self.clamp_backup_selection();
        self.rebuild_engine();
    }

    /// Rebuild the engine from the current config, system actions and audit
    /// log.
    pub(super) fn rebuild_engine(&mut self) {
        self.engine = Arc::new(
            DiagnosticEngine::new(&self.config)
                .with_restore_points(self.system_actions.restore_point)
                .with_audit_log(self.safety.audit_logger.clone()),
        );
    }

    /// Give the modules the settings changed while the run that just ended
    /// was using the engine.
    pub(super) fn catch_up_on_settings(&mut self) {
        if std::mem::take(&mut self.settings_changed_while_busy) {
            self.rebuild_engine();
        }
    }

    /// Kick off the automatic background GitHub release check at startup.
    ///
    /// Deliberately *not* part of [`App::new`]: constructing an `App` must stay
    /// free of network I/O so the test suite — which builds dozens of them
    /// inside `#[tokio::test]` — never reaches out to api.github.com. The
    /// desktop front end calls this once, right after construction.
    pub fn start_update_check(&mut self) {
        if self.usage.question && self.usage.is_first_start {
            // Defer the initial GitHub request until the user confirms the
            // first-start modal so no network traffic goes out before they can
            // opt out of update checks.
            self.update.deferred_startup_check = true;
            return;
        }
        if !self.config.check_for_updates {
            return;
        }
        self.spawn_update_check(false);
    }

    /// Manually check GitHub for updates from Settings > General.
    ///
    /// Runs regardless of `config.check_for_updates` and respects
    /// `config.check_for_prereleases`.
    pub fn check_for_updates_now(&mut self) {
        if self.update.manual_status == ManualUpdateStatus::Checking || self.is_updating {
            return;
        }
        self.spawn_update_check(true);
    }

    fn spawn_update_check(&mut self, manual: bool) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if manual {
            self.update.manual_status = ManualUpdateStatus::Checking;
            self.status_message = Some("Checking for updates...".to_string());
        }
        let tx = self.bg_tx.clone();
        let include_prereleases = self.config.check_for_prereleases;
        let check_fn = self.system_actions.check_for_update;
        handle.spawn(async move {
            let guard_tx = tx.clone();
            let guard = DropGuard::new(move || {
                let _ = guard_tx.send(BackgroundEvent::UpdateChecked {
                    manual,
                    outcome: UpdateCheckOutcome::Failed,
                });
            });
            let outcome = check_fn(include_prereleases).await;
            let _ = tx.send(BackgroundEvent::UpdateChecked { manual, outcome });
            guard.disarm();
        });
    }

    /// Repair the scheduled task and the Run entry for the settings that are on.
    ///
    /// Like [`App::start_update_check`], not part of [`App::new`]: the desktop
    /// front end calls it once, after handing the app the real machine.
    pub fn reconcile_background_integration(&mut self) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let reconcile = self.system_actions.reconcile_background;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let config = self.config.clone();
            let tx = self.bg_tx.clone();
            handle.spawn(async move {
                let blocking = tokio::task::spawn_blocking(move || reconcile(&config, &exe));
                let result = match tokio::time::timeout(Duration::from_secs(30), blocking).await {
                    Ok(Ok(res)) => res,
                    Ok(Err(_)) => Err("background task reconciliation stopped unexpectedly".into()),
                    Err(_) => Err("background task reconciliation timed out".into()),
                };
                let _ = tx.send(BackgroundEvent::BackgroundReconciled(result));
            });
            return;
        }
        let result = reconcile(&self.config, &exe);
        self.finish_background_reconcile(result);
    }

    pub(super) fn finish_background_reconcile(&mut self, result: Result<(), String>) {
        if let Err(e) = result {
            let problem = format!("The background scan could not be repaired: {e}");
            self.status_message = Some(match self.status_message.take() {
                Some(existing) if existing != "Ready" => format!("{existing} {problem}"),
                _ => problem,
            });
        }
    }

    /// How many repairs wait for a restart to finish. Windows' own pending
    /// restart is none of them, even as a scan from 0.8.0 saved it: "repaired"
    /// and waiting.
    pub fn repairs_waiting_for_restart(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| repair_waits_for_restart(i))
            .count()
    }

    /// Whether Windows waits for a restart: a repair needs one, or the scan
    /// found restart work Windows queued itself.
    pub fn restart_pending(&self) -> bool {
        self.issues.iter().any(waits_for_restart)
    }

    /// Open the restart confirmation dialog if there are issues pending a reboot.
    pub fn show_reboot_notice(&mut self) {
        if self.pending_confirm.is_some() || self.is_busy() || self.is_updating {
            return;
        }
        let reboot_issues: Vec<String> = self
            .issues
            .iter()
            .filter(|i| waits_for_restart(i))
            .map(|i| i.title.clone())
            .collect();
        if !reboot_issues.is_empty() {
            self.pending_confirm = Some(ConfirmRequest::RestartRequired {
                issues: reboot_issues,
            });
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn module_lists(
        engine: &DiagnosticEngine,
    ) -> (
        Vec<ModuleScanProgress>,
        Vec<(String, String, String, ModuleStatus)>,
    ) {
        let mut progress = Vec::new();
        let mut statuses = Vec::new();
        for m in engine.modules() {
            progress.push(ModuleScanProgress::new(
                m.id().to_string(),
                m.name().to_string(),
                m.icon().to_string(),
                m.scan_weight(),
            ));
            statuses.push((
                m.id().to_string(),
                m.name().to_string(),
                m.icon().to_string(),
                ModuleStatus::Idle,
            ));
        }
        (progress, statuses)
    }

    /// Saved module statuses laid over the current engine's module list, so a
    /// module added since the save still appears.
    pub(super) fn reconcile_module_statuses(
        defaults: &[ModuleStatusRow],
        saved: &[ModuleStatusRow],
    ) -> Vec<ModuleStatusRow> {
        defaults
            .iter()
            .map(|(id, name, icon, default)| {
                let status = saved
                    .iter()
                    .find(|(saved_id, ..)| saved_id == id)
                    .map_or(default, |(.., status)| status);
                (id.clone(), name.clone(), icon.clone(), status.clone())
            })
            .collect()
    }

    /// How long the scan has been running, or how long the last one took.
    pub fn scan_elapsed(&self) -> Option<Duration> {
        match self.scan.started_at {
            Some(start) => Some(start.elapsed()),
            None => self.scan.duration,
        }
    }

    /// How long the running repair step has been at it.
    pub fn repair_step_elapsed(&self) -> Option<Duration> {
        self.repair
            .step_since
            .filter(|_| self.repair.is_fixing)
            .map(|since| since.elapsed())
    }

    /// About how long the running repair step still needs: the time it took
    /// to get as far as its tool says, stretched to the rest of the way.
    /// `None` while the tool has said nothing, or too little to go on.
    pub fn repair_step_remaining(&self) -> Option<Duration> {
        time_left(self.repair_step_elapsed()?, self.repair.step_percent?)
    }

    /// How much of the repair run is done, counting the part of the running
    /// step its tool reports. The bar moves while DISM works instead of
    /// standing still for ten minutes.
    pub fn repair_fraction(&self) -> f32 {
        let done = (self.repair.fixed_count + self.repair.failed_count) as f32;
        let step = self.repair.step_percent.unwrap_or(0.0) / 100.0;
        ((done + step) / self.repair.total_to_fix.max(1) as f32).clamp(0.0, 1.0)
    }

    /// True while a scan, repair run, or registry rollback is in flight.
    pub fn is_busy(&self) -> bool {
        self.scan.is_scanning || self.repair.is_fixing || self.safety.is_restoring
    }

    /// True while an operation that modifies system state (repairs, registry
    /// rollback, or self-update installation) is in flight and should not be
    /// cut short by an immediate quit or reboot.
    pub fn is_mutating(&self) -> bool {
        self.repair.is_fixing || self.safety.is_restoring || self.is_updating
    }

    /// How far the running update's download is, from 0 to 1.
    ///
    /// `None` when no update runs, before its first bytes have arrived, and
    /// for a release that does not say how large its binary is: there is
    /// then nothing to measure the bytes against.
    pub fn update_download_fraction(&self) -> Option<f32> {
        if !self.is_updating {
            return None;
        }
        match self.update.download? {
            (_, 0) => None,
            (received, total) => Some((received as f32 / total as f32).clamp(0.0, 1.0)),
        }
    }

    /// Whether a dialog is on screen that takes the keyboard for itself:
    /// the ones `handle_key` answers before anything else.
    pub fn dialog_open(&self) -> bool {
        self.pending_confirm.is_some()
            || self.overlays.crash_report.is_some()
            || self.overlays.setting_input.is_some()
            || self.overlays.show_help
            || self.usage.question
            || self.usage.preview.is_some()
    }

    /// Advance to the next tab in cyclic order (BIOS-style right navigation).
    pub fn next_tab(&mut self) {
        self.active_tab = (self.active_tab + 1) % TAB_COUNT;
        self.on_tab_entered();
    }

    /// Go back to the previous tab in cyclic order (BIOS-style left navigation).
    pub fn prev_tab(&mut self) {
        self.active_tab = if self.active_tab == 0 {
            TAB_COUNT - 1
        } else {
            self.active_tab - 1
        };
        self.on_tab_entered();
    }

    /// Jump straight to a tab, as the number keys do.
    ///
    /// Out-of-range indices are ignored rather than clamped: silently landing on
    /// a neighbouring tab would be a worse answer than not moving at all.
    pub fn goto_tab(&mut self, index: usize) {
        if index >= TAB_COUNT {
            return;
        }
        self.active_tab = index;
        self.on_tab_entered();
    }

    /// Per-tab work that has to happen however the tab was reached.
    ///
    /// Only the Settings tab needs it: its audit log and backup list
    /// are read off disk, and both go stale the moment a repair run writes to
    /// them. Routing every entry point through here is what stops `[Tab]` and
    /// `→` from showing a different list than `[5]` does.
    fn on_tab_entered(&mut self) {
        if self.active_tab == TAB_SETTINGS {
            self.load_safety_data();
        }
    }

    // ------------------------------------------------------------ log buffers

    pub fn push_scan_log(&mut self, msg: impl Into<String>) {
        push_bounded_log(&mut self.scan.log_messages, msg);
    }

    pub fn push_repair_log(&mut self, line: impl Into<String>) {
        push_bounded_log(&mut self.repair.console_lines, line);
    }

    /// When the scan on screen started, in the audit log's format: its end
    /// minus its duration.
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

    /// Export the current scan/repair report as an HTML file in the reports directory.
    pub fn export_report(&mut self) -> Result<std::path::PathBuf, String> {
        if self.is_busy() {
            return Err(
                "Report export is not available while an operation is running.".to_string(),
            );
        }
        let report_dir = (self.system_actions.reports_dir)();
        let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
        let filename = format!("winmedic_report_{}.html", timestamp);
        let path = report_dir.join(filename);

        let health = DiagnosticEngine::calculate_health_score(&self.issues);
        self.safety.audit_entries = self.safety.audit_logger.recent_history();
        let entries = match self.scan_started() {
            Some(since) => DiagnosticReporter::audit_since(
                &self.safety.audit_logger.history_since(&since),
                &since,
            ),
            None => Vec::new(),
        };

        let notes: Vec<String> = self
            .scan
            .not_checked
            .iter()
            .map(|n| n.note.clone())
            .collect();
        DiagnosticReporter::save_report_with_diff(
            &path,
            &self.issues,
            health,
            &entries,
            self.scan.archived_issues.len(),
            &notes,
            self.scan.last_diff.as_ref(),
        )
        .map(|_| path)
        .map_err(|e| format!("Export failed: {}", e))
    }

    /// Whether the calm "Copied for AI" feedback badge is currently active.
    pub fn is_ai_copied(&self) -> bool {
        self.overlays
            .ai_copied_at
            .is_some_and(|at| at.elapsed() < AI_COPIED_FEEDBACK_DURATION)
    }

    /// Clear any active "Copied for AI" feedback (called on state changes).
    pub fn clear_ai_copied_feedback(&mut self) {
        self.overlays.ai_copied_at = None;
    }

    /// Copy a privacy-redacted, AI-ready diagnostic summary of the current
    /// scan to the clipboard via [`SystemActions::copy_to_clipboard`].
    pub fn copy_for_ai(&mut self) -> Result<(), String> {
        let ctx = AiPromptContext::for_this_pc();
        self.copy_for_ai_with(&ctx).map(|_| ())
    }

    /// Testable variant of [`Self::copy_for_ai`] with an explicitly injected
    /// [`AiPromptContext`], returning the exact redacted prompt that was
    /// passed to the clipboard seam.
    pub fn copy_for_ai_with(&mut self, ctx: &AiPromptContext) -> Result<String, String> {
        if self.is_busy() {
            let msg = "Copy for AI is not available while an operation is running.".to_string();
            self.status_message = Some(msg.clone());
            return Err(msg);
        }
        let has_scanned = self.scan.duration.is_some()
            || self.scan.last_timestamp.is_some()
            || !self.issues.is_empty();
        if !has_scanned {
            let msg = "Run a scan first before copying a summary for AI.".to_string();
            self.status_message = Some(msg.clone());
            return Err(msg);
        }

        let health = DiagnosticEngine::calculate_health_score(&self.issues);
        let notes: Vec<String> = self
            .scan
            .not_checked
            .iter()
            .map(|n| n.note.clone())
            .collect();
        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &self.issues,
                health_score: health,
                scan_diff: self.scan.last_diff.as_ref(),
                not_checked: &notes,
                archived_count: self.scan.archived_issues.len(),
            },
            ctx,
        );

        match self.system_actions.copy_to_clipboard(&prompt) {
            Ok(()) => {
                self.overlays.ai_copied_at = Some(Instant::now());
                self.status_message =
                    Some("Copied redacted diagnostic summary for AI to clipboard.".to_string());
                Ok(prompt)
            }
            Err(err) => {
                self.overlays.ai_copied_at = None;
                let msg = format!("Could not copy for AI: {err}");
                self.status_message = Some(msg.clone());
                Err(msg)
            }
        }
    }

    /// Persist the latest scan results, health score, and module statuses to disk.
    pub fn save_scan_state(&self) {
        // Guarded by the same seam as the browser and the UAC prompt: an `App`
        // that was never handed the real machine does not write to it, and an
        // in-progress scan must never overwrite the last completed scan on disk.
        if !self.system_actions.persist_scan_state || self.scan.is_scanning {
            return;
        }
        if let Some(state) = self.scan_to_save() {
            let _ = state.save();
        }
    }

    /// What [`Self::save_scan_state`] writes: the findings shown and the
    /// archived ones.
    pub(super) fn scan_to_save(&self) -> Option<ScanState> {
        // Stamped with the scan's time, not the save's. A tick in triage is not
        // a new scan, and [`Self::poll_external_scan_updates`] tells a scan from
        // another process apart by exactly this timestamp. Nothing scanned,
        // nothing to save — and nothing to overwrite a helper's results with.
        let timestamp = self.scan.last_timestamp.clone()?;
        let mut state = ScanState::new(
            self.scan.health_score,
            self.issues.clone(),
            self.module_statuses.clone(),
            self.scan.duration.map(|d| d.as_secs()),
        )
        .with_archived(self.scan.archived_issues.clone())
        .with_not_checked(self.scan.not_checked.clone());
        state.timestamp = timestamp;
        Some(state)
    }

    /// Check if an external background scan (e.g. from WinMedicHelper) saved newer results.
    ///
    /// Gated on the background helper being enabled, offloaded off the UI thread
    /// via `spawn_blocking`, and skipped while busy or while a confirmation
    /// dialog is open so findings are never mutated underneath the user.
    pub fn poll_external_scan_updates(&mut self) {
        if !self.config.helper_enabled
            || self.is_busy()
            || self.pending_confirm.is_some()
            || !self.system_actions.persist_scan_state
            || self.scan.external_poll_in_flight
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        self.scan.external_poll_in_flight = true;
        let prev_stamp = self.scan.external_file_stamp;
        let tx = self.bg_tx.clone();
        handle.spawn_blocking(move || {
            let guard_tx = tx.clone();
            let guard = DropGuard::new(move || {
                let _ = guard_tx.send(BackgroundEvent::ExternalScanChecked {
                    stamp: prev_stamp,
                    state: None,
                });
            });
            let path = ScanState::file_path();
            let stamp = std::fs::metadata(&path)
                .ok()
                .and_then(|meta| meta.modified().ok().map(|mtime| (mtime, meta.len())));
            let state = if stamp.is_some() && stamp != prev_stamp {
                ScanState::load_from(&path)
            } else {
                None
            };
            let _ = tx.send(BackgroundEvent::ExternalScanChecked { stamp, state });
            guard.disarm();
        });
    }

    /// Show the results a background scan saved, the archived ones sorted
    /// out.
    pub(super) fn take_in_background_scan(&mut self, mut saved: ScanState) {
        let mut all = std::mem::take(&mut saved.issues);
        all.append(&mut saved.archived_issues);
        // No reboot can have happened in between — it would have ended this
        // process — so a pending restart is still pending.
        let known: Vec<Issue> = self
            .issues
            .iter()
            .chain(&self.scan.archived_issues)
            .cloned()
            .collect();
        carry_over(&mut all, &known);
        keep_waiting(&mut all, &known);
        let (shown, archived) = split_archived(all, &self.config.archived_findings);

        let (module_progress_list, default_statuses) = Self::module_lists(&self.engine);
        self.module_statuses =
            Self::reconcile_module_statuses(&default_statuses, &saved.module_statuses);
        self.scan.module_progress_list = module_progress_list;
        self.scan.not_checked = std::mem::take(&mut saved.not_checked);
        self.scan.health_score = DiagnosticEngine::calculate_health_score(&shown);
        self.scan.last_diff = None;
        self.repair.last_repair = None;
        self.repair.last_simulation = None;
        self.issues = shown;
        self.scan.archived_issues = archived;
        self.recount_module_statuses();
        self.scan.duration = saved.scan_duration_secs.map(Duration::from_secs);
        self.clamp_filtered_selection();

        let message = format!(
            "Loaded background scan from {} (health: {}/100).",
            saved.timestamp, self.scan.health_score
        );
        self.scan.last_timestamp = Some(saved.timestamp);
        self.clear_ai_copied_feedback();
        self.push_scan_log(message.clone());
        self.status_message = Some(message);
    }
}

/// What is left of a step that got to `percent` in `elapsed`, if it keeps its
/// pace. Below one percent there is no pace to speak of, and more than two
/// hours is past the point where WinMedic stops the tool anyway.
fn time_left(elapsed: Duration, percent: f32) -> Option<Duration> {
    if percent >= 100.0 {
        return Some(Duration::ZERO);
    }
    if percent < 1.0 {
        return None;
    }
    let percent = f64::from(percent);
    let left = elapsed.as_secs_f64() * (100.0 - percent) / percent;
    (left <= 2.0 * 60.0 * 60.0).then(|| Duration::from_secs_f64(left.round()))
}

/// Whether `issue` is settled by restarting Windows: a repair that needs the
/// restart to finish, or Windows' own queued restart work. A restart settles
/// both; if Windows queued more, the next scan finds it again.
pub(crate) fn waits_for_restart(issue: &Issue) -> bool {
    issue.is_reboot_pending || (issue.id == REBOOT_PENDING && !issue.is_fixed)
}

/// Whether `issue` is a repair that waits for the restart to finish.
/// Windows' own pending restart is none, even as a scan from 0.8.0 saved it:
/// "repaired" and waiting.
pub(crate) fn repair_waits_for_restart(issue: &Issue) -> bool {
    issue.is_reboot_pending && issue.id != REBOOT_PENDING
}

/// A fresh scan knows nothing of the decisions made against the last one,
/// `known`: which findings the user unticked, which repairs wait for the
/// restart, which failed and why. Carried over to the `fresh` findings that
/// are still reported, or the next repair run repairs what was deliberately
/// left out, and schedules again what only waits for the restart.
///
/// Only while Windows has not restarted since `known` was scanned: after a
/// restart nothing waits for it any more.
///
/// The tick is a decision about a finding that is still open. One that was
/// repaired keeps the tick it was repaired with, and a finding that comes
/// back after its repair is a new one: it starts as its check ticks it. The
/// Recycle Bin, emptied once, came back ticked as soon as it had refilled,
/// and the next repair run emptied it unasked (#261).
pub(crate) fn carry_over(fresh: &mut [Issue], known: &[Issue]) {
    for issue in fresh {
        let Some(known) = known.iter().find(|i| i.id == issue.id) else {
            continue;
        };
        if known.is_reboot_pending {
            issue.is_reboot_pending = true;
            issue.is_selected = false;
        } else if !known.is_fixed {
            issue.is_selected = known.is_selected && !issue.advice_only;
        }
        if issue.fix_error.is_none() {
            issue.fix_error = known.fix_error.clone();
        }
    }
}

/// Add to `fresh` the repairs in `known` that wait for the restart and that
/// `fresh` no longer reports. The page file, the service grouping threshold
/// and the Winsock reset read as repaired the moment they are written, so a
/// scan before the restart drops them; they still wait for it.
pub(crate) fn keep_waiting(fresh: &mut Vec<Issue>, known: &[Issue]) {
    let gone: Vec<Issue> = known
        .iter()
        .filter(|w| repair_waits_for_restart(w) && !fresh.iter().any(|i| i.id == w.id))
        .cloned()
        .collect();
    fresh.extend(gone);
}

/// Whether restarting Windows settles `issue`: what waits for the restart,
/// and the advice to restart after weeks without one (Fast Startup off). With
/// Fast Startup on, the overdue restart is left for the next scan: whether a
/// "shut down" and start, which does not reset the uptime, counts up the boot
/// id is not known.
fn settled_by_restart(issue: &Issue) -> bool {
    waits_for_restart(issue) || (issue.id == RESTART_OVERDUE && issue.advice_only)
}

/// Windows has restarted since the saved scan: what waited for it is done.
fn settle_after_restart(issues: &mut [Issue]) {
    for issue in issues.iter_mut().filter(|i| settled_by_restart(i)) {
        issue.is_reboot_pending = false;
        issue.is_fixed = true;
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
