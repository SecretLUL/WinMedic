//! Application state and behaviour for the interactive front end.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`state`] | The [`App`] struct, sub-state containers, construction, log buffers, report export |
//! | [`host`] | Stateful, inert-by-default [`DesktopHost`] OS port |
//! | [`scan_state`] | Persistence and reload migration of `last_scan.json` |
//! | [`archive`] | Archived findings: filtered out on ingest and restored from Settings |
//! | [`input`] | Toolkit-neutral key dispatch |
//! | [`run_control`] | Starting, cancelling, and simulating scans and repairs |
//! | [`events`] | Non-blocking draining of scan, repair, and background channels into state |
//! | [`filters`] | Severity/module filtering, live search, and triage selection |
//! | [`preview`] | Repair impact forecast (space, benefits, pace) for Easy mode |
//! | [`safety`] | Registry backups, restore points, and rollback requests |
//! | [`confirm`] | Confirmation modal, self-update install/restart, and self-removal |
//! | [`crash_offer`] | Post-crash banner offer and crash report preview/export |
//! | [`usage`] | First-start/usage consent modal and anonymous usage report assembly |
//! | [`settings`] | Settings pages, keyboard navigation, and config persistence |

use crate::utils::self_update::{InstalledUpdate, UpdateFailure};
use crate::utils::updater::UpdateCheckOutcome;
use std::collections::VecDeque;

pub mod archive;
pub mod confirm;
pub mod crash_offer;
pub mod events;
pub mod filters;
pub mod host;
pub mod input;
pub mod preview;
pub mod run_control;
pub mod safety;
pub mod scan_state;
pub mod settings;
pub mod state;
pub mod usage;

pub use confirm::ConfirmRequest;
pub use host::{
    CrashProbeFuture, DesktopHost, InertDesktopHost, RealDesktopHost, RestorePointsFuture,
    UpdateCheckFuture,
};
pub use input::{Key, handle_key};
pub use scan_state::ScanState;
pub use settings::SettingsPage;
pub use state::{
    ActiveModal, ActiveModalKind, App, ConfirmModal, ManualUpdateStatus, RepairSession,
    SafetyFocus, SafetyState, ScanSession, SettingInput, UiOverlays, UpdateState,
    UsageConsentState, UsageState,
};

/// Maximum number of log lines kept in memory for scan and repair terminal buffers.
pub const MAX_LOG_LINES: usize = 2000;

/// Number of views in the main navigation.
pub const TAB_COUNT: usize = 2;

/// Scan, review, and repair — unified on one page so the header always shows
/// current machine state and the single next action that makes sense.
pub const TAB_HOME: usize = 0;
/// Settings and safety surface — configuration, audit log, registry backups,
/// VSS restore points, and `[U]` rollback.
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
    /// What an earlier version registered with Windows was looked for as the
    /// window started: whether a background scan task was removed.
    LegacyRegistrationsRemoved(Result<bool, String>),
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
fn push_bounded_log(buffer: &mut VecDeque<String>, line: impl Into<String>) {
    if buffer.len() >= MAX_LOG_LINES {
        buffer.pop_front();
    }
    buffer.push_back(line.into());
}
