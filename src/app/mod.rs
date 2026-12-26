//! Application state, background events, and toolkit-neutral interactions.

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

pub const MAX_LOG_LINES: usize = 2000;
pub const TAB_COUNT: usize = 2;
pub const TAB_HOME: usize = 0;
pub const TAB_SETTINGS: usize = 1;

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
    CrashesFound {
        logs: Vec<String>,
        events: Vec<crate::utils::event_xml::EventRecord>,
    },
    LegacyRegistrationsRemoved(Result<bool, String>),
}

/// Runs a fallback closure on drop unless disarmed so panics never wedge busy flags.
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

fn push_bounded_log(buffer: &mut VecDeque<String>, line: impl Into<String>) {
    if buffer.len() >= MAX_LOG_LINES {
        buffer.pop_front();
    }
    buffer.push_back(line.into());
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::safety::reg_backup::{BackupKind, BackupRecord};

    pub(crate) fn test_issue(id: &str, module: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            module,
            format!("Title {id}"),
            "Category",
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    pub(crate) fn test_backup(id: &str, kind: BackupKind) -> BackupRecord {
        BackupRecord {
            id: id.into(),
            timestamp: "2026-01-01 12:00:00".into(),
            description: format!("backup {id}"),
            key_path: format!(r"HKCU\Test\{id}"),
            file_path: format!(r"C:\backups\{id}.reg"),
            kind,
        }
    }

    #[cfg(windows)]
    pub(crate) fn make_junction(link: &std::path::Path, target: &std::path::Path) {
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
}
