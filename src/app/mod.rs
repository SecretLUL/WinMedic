//! Application state and behaviour for the interactive front end.
//!
//! This used to be one 1400-line file holding UI state, key dispatch, filtering,
//! run orchestration, backup listing and the update notice together. The split
//! follows what each piece is *for*, so a change to triage filtering does not
//! touch the same file as a change to how a repair run starts:
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`state`] | The [`App`] struct, construction, log buffers |
//! | [`archive`] | Archived findings: sorted out as they come in, brought back from Settings |
//! | [`input`] | Key dispatch — the only place a keystroke maps to an action |
//! | [`run_control`] | Starting, cancelling and simulating scans and repairs |
//! | [`events`] | Draining scan, repair and background channels into state |
//! | [`filters`] | Severity/module filtering, live search, issue selection |
//! | [`preview`] | What a repair run will free and fix, for Easy mode |
//! | [`safety`] | Registry backups, restore points, rollback requests |
//! | [`confirm`] | The confirmation modal and the parked update notice |
//! | [`settings`] | Settings navigation and persistence, the Easy / Advanced switch |

use crate::utils::self_update::{InstalledUpdate, UpdateFailure};
use crate::utils::updater::UpdateCheckOutcome;
use std::collections::VecDeque;

pub mod archive;
pub mod confirm;
pub mod crash_offer;
pub mod events;
pub mod filters;
pub mod input;
pub mod preview;
pub mod run_control;
pub mod safety;
pub mod scan_state;
pub mod settings;
pub mod state;
pub mod usage;

pub use confirm::{ConfirmRequest, SystemActions};
pub use input::{Key, handle_key};
pub use scan_state::ScanState;
pub use settings::SettingsPage;
pub use state::{
    App, ManualUpdateStatus, RepairSession, SafetyFocus, SafetyState, ScanSession, SettingInput,
    UiOverlays, UpdateState, UsageState,
};

/// Maximum number of log lines kept in memory for scan and repair terminal buffers.
pub const MAX_LOG_LINES: usize = 2000;

/// Number of views in the main navigation.
pub const TAB_COUNT: usize = 2;

/// Scan, review and repair — the whole job, on one page.
///
/// This used to be four tabs (dashboard, scanner, triage, repair centre), and
/// the user had to know which one the next step lived on. They are one page
/// now: the header says what state the machine is in and offers the one action
/// that makes sense next, and the body shows whatever that state has to show.
pub const TAB_HOME: usize = 0;
/// Settings *and* the safety surface — audit log, registry backups, VSS
/// restore points and the `[U]` rollback.
///
/// These used to be two tabs. They were merged because the old "Backups & Logs"
/// tab was a read-only wall of text that nobody navigated to, while every action
/// it offered ([U] rollback, [R] refresh) is the same kind of "what is this tool
/// allowed to do to my machine" decision the settings list already covers.
pub const TAB_SETTINGS: usize = 1;

/// Results of short-lived background tasks that are not part of a scan or a
/// repair run (restore point lookups, registry rollbacks, update checks).
#[derive(Debug, Clone)]
pub enum BackgroundEvent {
    RestorePointsLoaded(Vec<String>),
    RollbackFinished {
        success: bool,
        message: String,
    },
    UpdateChecked {
        manual: bool,
        outcome: UpdateCheckOutcome,
    },
    /// One step of an in-place update, for the status line.
    UpdateInstallStep(String),
    /// How much of an in-place update's binary has arrived, of how much;
    /// `total` is 0 when the release does not say.
    UpdateDownloaded {
        received: u64,
        total: u64,
    },
    /// An in-place update finished, one way or the other.
    ///
    /// `release_url` travels along so that a failure can still put the user in
    /// front of the manual download without another lookup.
    UpdateInstallFinished {
        version: String,
        release_url: String,
        result: Result<InstalledUpdate, UpdateFailure>,
    },
    /// The crash logs, and what Windows logged of WinMedic's crashes, read
    /// as the window starts (#236).
    CrashesFound {
        logs: Vec<String>,
        events: Vec<crate::utils::event_xml::EventRecord>,
    },
    /// Background completion of syncing the WinMedicHelper scheduled task.
    HelperTaskSynced {
        seq: u64,
        setting_id: crate::config::SettingId,
        requested_enabled: bool,
        base_message: String,
        result: Result<(), String>,
    },
    /// Background completion of startup scheduled-task reconciliation.
    BackgroundReconciled(Result<(), String>),
    /// Background check of `%ProgramData%\WinMedic\last_scan.json` for external
    /// updates saved by WinMedicHelper.
    ExternalScanChecked {
        stamp: Option<(std::time::SystemTime, u64)>,
        state: Option<ScanState>,
    },
}

/// Runs a fallback closure on drop unless disarmed.
///
/// Used around spawned background tasks so a panic or task abort still emits
/// a terminal [`BackgroundEvent`] and never leaves UI busy flags wedged.
pub(super) struct DropGuard<F: FnOnce()> {
    on_drop: Option<F>,
}

impl<F: FnOnce()> DropGuard<F> {
    pub(super) fn new(on_drop: F) -> Self {
        Self {
            on_drop: Some(on_drop),
        }
    }

    pub(super) fn disarm(mut self) {
        self.on_drop = None;
    }
}

impl<F: FnOnce()> Drop for DropGuard<F> {
    fn drop(&mut self) {
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}

/// Append to a log buffer, evicting the oldest line once it is full.
///
/// Private to `app`, but visible to every child module because a private item
/// is in scope for the module it is declared in and all of its descendants.
fn push_bounded_log(buffer: &mut VecDeque<String>, line: impl Into<String>) {
    if buffer.len() >= MAX_LOG_LINES {
        buffer.pop_front();
    }
    buffer.push_back(line.into());
}
