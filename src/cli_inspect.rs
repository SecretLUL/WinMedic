//! Read-only CLI inspection commands for AI coding agents and scripts.
//!
//! Provides `--status`, `--show <issue_id>`, `--list-modules`, and
//! `--history [--last N]` without rescanning or mutating the host, plus shared
//! redaction helpers (`redact_text`, `redact_json_value`) reused by other CLI
//! modules so cloud coding agents never receive usernames, computer names,
//! domains, user profile paths, SIDs, or URL query secrets.
//!
//! All filesystem paths, identity data, reboot-pending checks, and module
//! enumeration sit behind [`InspectEnv`]. Only [`InspectEnv::real`] wires live
//! `%ProgramData%` paths and Windows registry checks; unit tests construct
//! [`InspectEnv`] directly against temporary directories.

use crate::app::scan_state::{ScanState, ScanStateLoadError};
use crate::cli::output::{self, CliOutcome, render_report_outcome};
pub use crate::cli::output::{OutputOptions as InspectOptions, redact_json_value, redact_text};
use crate::engine::exit_code;
use crate::engine::issue::{Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot, ScanSnapshotStore};
use crate::modules::{self, ModuleConfig, ModuleStatus, NotChecked};
use crate::safety::audit::{AuditEntry, AuditLogger, HISTORY_FILE_NAME, HistoryReadError};
use crate::utils::cmd::MockCommandRunner;
use crate::utils::crash_report::Identity;

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

/// Default number of entries returned by `--history` when `--last` is omitted.
pub const DEFAULT_HISTORY_LIMIT: usize = 20;

/// Result of checking whether Windows is waiting for a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootPendingStatus {
    pub pending: bool,
    pub reason: Option<String>,
}

/// Metadata for one registered diagnostic module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// Injectable environment for read-only CLI inspection commands.
///
/// Only [`InspectEnv::real`] references live `%ProgramData%` paths, Windows
/// reboot-pending registry keys, and the host [`Identity`]. Construction itself
/// performs no file or registry I/O.
pub struct InspectEnv {
    pub scan_state_path: PathBuf,
    pub snapshot_store: ScanSnapshotStore,
    pub history_path: PathBuf,
    pub identity: Identity,
    pub check_reboot_pending: Box<dyn Fn() -> RebootPendingStatus + Send + Sync>,
    pub list_modules: Box<dyn Fn() -> Vec<ModuleInfo> + Send + Sync>,
}

impl InspectEnv {
    /// Build an environment backed by the live machine's `%ProgramData%` paths,
    /// identity, reboot-pending registry check, and registered module metadata.
    pub fn real() -> Self {
        Self {
            scan_state_path: ScanState::file_path(),
            snapshot_store: ScanSnapshotStore::real(),
            history_path: crate::utils::known_folders::app_logs_dir().join(HISTORY_FILE_NAME),
            identity: Identity::of_this_pc(),
            check_reboot_pending: Box::new(live_reboot_pending),
            list_modules: Box::new(registered_modules),
        }
    }
}

/// Summary counts in a [`StatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCounts {
    pub total: usize,
    pub open: usize,
    pub open_critical: usize,
    pub open_warning: usize,
    pub open_info: usize,
    pub advice_only: usize,
    pub fixed: usize,
    pub reboot_pending: usize,
    pub failed: usize,
    pub archived: usize,
}

/// Per-module outcome stored in `last_scan.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleStatusEntry {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub status: ModuleStatus,
}

/// Compact issue entry included in [`StatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusIssueSummary {
    pub id: String,
    pub module: String,
    pub title: String,
    pub severity: Severity,
    pub risk_score: RiskScore,
    pub status: String,
    pub advice_only: bool,
    pub requires_reboot: bool,
    pub is_reboot_pending: bool,
    pub is_fixed: bool,
    pub fix_error: Option<String>,
}

/// Structured output payload for `--status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub timestamp: String,
    pub health_score: u8,
    pub scan_duration_secs: Option<u64>,
    pub reboot_pending: bool,
    pub reboot_reason: Option<String>,
    pub pending_restart_issue_ids: Vec<String>,
    pub counts: StatusCounts,
    pub issues: Vec<StatusIssueSummary>,
    pub module_statuses: Vec<ModuleStatusEntry>,
    pub not_checked: Vec<NotChecked>,
    pub scan_diff: Option<ScanDiff>,
}

/// Full untruncated issue payload for `--show <issue_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowIssueReport {
    pub scan_timestamp: String,
    pub id: String,
    pub module: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub risk_score: RiskScore,
    pub repair_phase: RepairPhase,
    pub repair_phase_label: String,
    pub status: String,
    pub description: String,
    pub technical_details: String,
    pub recommended_fix: String,
    pub fix_steps: Vec<String>,
    pub default_selected: bool,
    pub is_fixed: bool,
    pub requires_reboot: bool,
    pub is_reboot_pending: bool,
    pub advice_only: bool,
    pub is_repairable: bool,
    pub archived: bool,
    pub fix_error: Option<String>,
    pub nothing_to_remove: Option<String>,
    pub reclaimable_bytes: Option<u64>,
    pub benefit: Option<RepairBenefit>,
    pub pace: Option<RepairPace>,
    pub frees_unmeasured: bool,
    pub deletes_files: bool,
    pub deselect_on_failure: bool,
    pub timestamp: String,
}

/// Structured output payload for `--list-modules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListModulesReport {
    pub count: usize,
    pub modules: Vec<ModuleInfo>,
}

/// Structured output payload for `--history [--last N]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryReport {
    pub limit: usize,
    pub returned: usize,
    pub truncated: bool,
    pub history_found: bool,
    /// Chronological order (oldest first), matching [`crate::safety::audit::AuditLogger`].
    pub entries: Vec<AuditEntry>,
}

/// Structured JSON error payload returned on inspection failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectError {
    pub error_code: String,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue_id: Option<String>,
}

/// Return metadata for all registered diagnostic modules without touching the
/// host OS (instantiates modules with [`MockCommandRunner`] and inert paths).
pub fn registered_modules() -> Vec<ModuleInfo> {
    let runner = Arc::new(MockCommandRunner::new());
    modules::get_all_modules_with_runner(&ModuleConfig::default(), runner)
        .into_iter()
        .map(|module| ModuleInfo {
            id: module.id().to_string(),
            name: module.name().to_string(),
            description: module.description().to_string(),
        })
        .collect()
}

/// Testable implementation of `--status` using an injected [`InspectEnv`].
pub fn run_status_with(options: InspectOptions, env: &InspectEnv) -> CliOutcome {
    let state = match ScanState::load_from_checked(&env.scan_state_path) {
        Ok(state) => state,
        Err(err) => return scan_state_error_outcome(err, options, &env.identity),
    };

    let reboot = (env.check_reboot_pending)();
    let scan_diff = resolve_status_scan_diff(&state, &env.snapshot_store);

    let report = build_status_report(state, reboot, scan_diff);
    finish_inspect_report(
        &report,
        "status report",
        None,
        options,
        &env.identity,
        render_status_text,
    )
}

fn parse_scan_timestamp(ts: &str) -> Option<chrono::NaiveDateTime> {
    chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S").ok()
}

fn compare_scan_timestamps(lhs: &str, rhs: &str) -> std::cmp::Ordering {
    match (parse_scan_timestamp(lhs), parse_scan_timestamp(rhs)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => lhs.cmp(rhs),
    }
}

/// Resolve the before/after [`ScanDiff`] for `--status` without ever producing
/// an empty self-diff against the same scan or an inverted backwards-in-time
/// diff when a headless `--scan` has moved `last_scan_snapshot.json` ahead of
/// `last_scan.json`.
fn resolve_status_scan_diff(
    state: &ScanState,
    snapshot_store: &ScanSnapshotStore,
) -> Option<ScanDiff> {
    // 1. Prefer the forward diff persisted alongside `last_scan.json` itself
    //    (captured when the GUI scan completed and cleared after repairs).
    if let Some(ref diff) = state.scan_diff
        && compare_scan_timestamps(&diff.previous_timestamp, &diff.current_timestamp).is_le()
    {
        return Some(diff.clone());
    }

    // 2. Fall back to `last_scan_snapshot.json` for legacy `last_scan.json`
    //    files without `scan_diff`, triage re-saves that omit `scan_diff`, or
    //    failed-module GUI scans whose baseline snapshot stayed at the prior scan.
    let stored = snapshot_store.load()?;
    let current = ScanSnapshot::from_issues_at(&state.issues, state.health_score, &state.timestamp);
    match compare_scan_timestamps(&stored.timestamp, &current.timestamp) {
        std::cmp::Ordering::Less => Some(stored.diff_against(&current)),
        std::cmp::Ordering::Equal => {
            if stored.same_scan_state(&current) {
                stored.previous_diff.filter(|diff| {
                    compare_scan_timestamps(&diff.previous_timestamp, &diff.current_timestamp)
                        .is_le()
                })
            } else {
                None
            }
        }
        // `last_scan_snapshot.json` is newer than `last_scan.json` (e.g. a
        // headless `--scan` ran after the last GUI scan): never diff backwards
        // in time.
        std::cmp::Ordering::Greater => None,
    }
}

/// Testable implementation of `--show <issue_id>` using an injected [`InspectEnv`].
///
/// Validates `issue_id` via the canonical [`crate::cli::validate_issue_id`]
/// rule, searches active findings first and archived findings second, and
/// returns exit code [`exit_code::USAGE`] (`8`) when `issue_id` is invalid or
/// absent from the saved scan state.
pub fn run_show_with(issue_id: &str, options: InspectOptions, env: &InspectEnv) -> CliOutcome {
    let validated_id = match crate::cli::validate_issue_id(issue_id) {
        Ok(id) => id,
        Err(err) => {
            return error_outcome(
                exit_code::USAGE,
                "invalid_issue_id",
                err.to_string(),
                Some(issue_id.to_string()),
                options,
                &env.identity,
            );
        }
    };

    let state = match ScanState::load_from_checked(&env.scan_state_path) {
        Ok(state) => state,
        Err(err) => return scan_state_error_outcome(err, options, &env.identity),
    };

    let found = state
        .issues
        .iter()
        .find(|issue| issue.id == validated_id)
        .map(|issue| (issue, false))
        .or_else(|| {
            state
                .archived_issues
                .iter()
                .find(|issue| issue.id == validated_id)
                .map(|issue| (issue, true))
        });

    let Some((issue, archived)) = found else {
        return error_outcome(
            exit_code::USAGE,
            "issue_not_found",
            format!("Issue '{validated_id}' was not found in the saved scan state."),
            Some(validated_id.to_string()),
            options,
            &env.identity,
        );
    };

    let report = build_show_issue_report(issue, &state.timestamp, archived);
    finish_inspect_report(
        &report,
        "issue report",
        Some(validated_id.to_string()),
        options,
        &env.identity,
        render_show_text,
    )
}

/// Testable implementation of `--list-modules` using an injected [`InspectEnv`].
pub fn run_list_modules_with(options: InspectOptions, env: &InspectEnv) -> CliOutcome {
    let modules = (env.list_modules)();
    let report = ListModulesReport {
        count: modules.len(),
        modules,
    };

    finish_inspect_report(
        &report,
        "module list",
        None,
        options,
        &env.identity,
        render_modules_text,
    )
}

/// Testable implementation of `--history [--last N]` using an injected [`InspectEnv`].
///
/// Defaults to [`DEFAULT_HISTORY_LIMIT`] (`20`) when `last` is `None`. Entries
/// are returned in chronological order (oldest first). A missing history file
/// returns exit code [`exit_code::OK`] with `history_found: false` and an empty
/// `entries` list; symlink/junction paths or I/O errors fail closed with
/// [`exit_code::INTERNAL_ERROR`].
pub fn run_history_with(
    last: Option<usize>,
    options: InspectOptions,
    env: &InspectEnv,
) -> CliOutcome {
    let limit = last.unwrap_or(DEFAULT_HISTORY_LIMIT);
    let read = match AuditLogger::read_tail_from(&env.history_path, limit) {
        Ok(read) => read,
        Err(err) => {
            let (error_code, message) = match err {
                HistoryReadError::UnsafeOrDenied(detail) => (
                    "history_unsafe_or_denied",
                    format!(
                        "Refusing to read history at '{}': {detail}",
                        env.history_path.display()
                    ),
                ),
                HistoryReadError::Io(detail) => (
                    "history_io_error",
                    format!(
                        "Failed to read history at '{}': {detail}",
                        env.history_path.display()
                    ),
                ),
            };
            return error_outcome(
                exit_code::INTERNAL_ERROR,
                error_code,
                message,
                None,
                options,
                &env.identity,
            );
        }
    };

    let report = HistoryReport {
        limit,
        returned: read.entries.len(),
        truncated: read.truncated,
        history_found: read.file_present,
        entries: read.entries,
    };

    finish_inspect_report(
        &report,
        "history report",
        None,
        options,
        &env.identity,
        render_history_text,
    )
}

fn finish_inspect_report<T: Serialize>(
    report: &T,
    label: &str,
    issue_id: Option<String>,
    options: InspectOptions,
    identity: &Identity,
    render_text: impl FnOnce(&T) -> String,
) -> CliOutcome {
    match render_report_outcome(exit_code::OK, report, options, identity, false, render_text) {
        Ok(outcome) => outcome,
        Err(err) => error_outcome(
            exit_code::INTERNAL_ERROR,
            "serialization_error",
            format!("Failed to serialize {label}: {err}"),
            issue_id,
            options,
            identity,
        ),
    }
}

fn scan_state_error_outcome(
    err: ScanStateLoadError,
    options: InspectOptions,
    identity: &Identity,
) -> CliOutcome {
    let (code, message) = match err {
        ScanStateLoadError::Missing { path } => (
            "scan_state_missing",
            format!(
                "No saved scan state found at '{}'. Run a scan in the WinMedic window first.",
                path.display()
            ),
        ),
        ScanStateLoadError::UnsafeOrDenied { path, detail } => (
            "scan_state_unsafe_or_denied",
            format!(
                "Refusing to read scan state at '{}': {detail}",
                path.display()
            ),
        ),
        ScanStateLoadError::Corrupt { path, detail } => (
            "scan_state_corrupt",
            format!(
                "Saved scan state at '{}' is invalid: {detail}",
                path.display()
            ),
        ),
        ScanStateLoadError::IncompatibleFormat { path, found } => (
            "scan_state_incompatible_format",
            format!(
                "Saved scan state at '{}' uses incompatible format version {found}. Run a new scan to regenerate it.",
                path.display()
            ),
        ),
        ScanStateLoadError::Io { path, detail } => (
            "scan_state_io_error",
            format!(
                "Failed to read saved scan state at '{}': {detail}",
                path.display()
            ),
        ),
    };
    error_outcome(
        exit_code::INTERNAL_ERROR,
        code,
        message,
        None,
        options,
        identity,
    )
}

fn build_status_report(
    state: ScanState,
    reboot: RebootPendingStatus,
    scan_diff: Option<ScanDiff>,
) -> StatusReport {
    let mut open = 0usize;
    let mut open_critical = 0usize;
    let mut open_warning = 0usize;
    let mut open_info = 0usize;
    let mut advice_only = 0usize;
    let mut fixed = 0usize;
    let mut reboot_pending = 0usize;
    let mut failed = 0usize;

    let mut pending_restart_issue_ids: Vec<String> = Vec::new();
    let mut summaries = Vec::with_capacity(state.issues.len());

    for issue in &state.issues {
        if is_pending_restart_issue(issue) {
            pending_restart_issue_ids.push(issue.id.clone());
        }
        if issue.is_fixed || issue.nothing_to_remove.is_some() {
            fixed += 1;
        } else if issue.is_reboot_pending {
            reboot_pending += 1;
        } else {
            open += 1;
            match issue.severity {
                Severity::Critical => open_critical += 1,
                Severity::Warning => open_warning += 1,
                Severity::Info => open_info += 1,
            }
            if issue.fix_error.is_some() {
                failed += 1;
            }
            if issue.advice_only {
                advice_only += 1;
            }
        }
        summaries.push(StatusIssueSummary {
            id: issue.id.clone(),
            module: issue.module_id.clone(),
            title: issue.title.clone(),
            severity: issue.severity,
            risk_score: issue.risk_score,
            status: issue_status_label(issue).to_string(),
            advice_only: issue.advice_only,
            requires_reboot: issue.requires_reboot,
            is_reboot_pending: issue.is_reboot_pending,
            is_fixed: issue.is_fixed,
            fix_error: issue.fix_error.clone(),
        });
    }

    for archived in &state.archived_issues {
        if is_pending_restart_issue(archived) {
            pending_restart_issue_ids.push(archived.id.clone());
        }
    }

    let module_statuses = state
        .module_statuses
        .into_iter()
        .map(|(id, name, icon, status)| ModuleStatusEntry {
            id,
            name,
            icon,
            status,
        })
        .collect();

    StatusReport {
        timestamp: state.timestamp,
        health_score: state.health_score,
        scan_duration_secs: state.scan_duration_secs,
        reboot_pending: reboot.pending,
        reboot_reason: reboot.reason,
        pending_restart_issue_ids,
        counts: StatusCounts {
            total: state.issues.len(),
            open,
            open_critical,
            open_warning,
            open_info,
            advice_only,
            fixed,
            reboot_pending,
            failed,
            archived: state.archived_issues.len(),
        },
        issues: summaries,
        module_statuses,
        not_checked: state.not_checked,
        scan_diff,
    }
}

fn build_show_issue_report(issue: &Issue, scan_timestamp: &str, archived: bool) -> ShowIssueReport {
    let phase = issue.effective_repair_phase();
    ShowIssueReport {
        scan_timestamp: scan_timestamp.to_string(),
        id: issue.id.clone(),
        module: issue.module_id.clone(),
        title: issue.title.clone(),
        category: issue.category.clone(),
        severity: issue.severity,
        risk_score: issue.risk_score,
        repair_phase: phase,
        repair_phase_label: phase.label().to_string(),
        status: issue_status_label(issue).to_string(),
        description: issue.description.clone(),
        technical_details: issue.technical_details.clone(),
        recommended_fix: issue.recommended_fix.clone(),
        fix_steps: issue.fix_steps.clone(),
        default_selected: issue.is_selected,
        is_fixed: issue.is_fixed,
        requires_reboot: issue.requires_reboot,
        is_reboot_pending: issue.is_reboot_pending,
        advice_only: issue.advice_only,
        is_repairable: issue.is_repairable(),
        archived,
        fix_error: issue.fix_error.clone(),
        nothing_to_remove: issue.nothing_to_remove.clone(),
        reclaimable_bytes: issue.reclaimable_bytes,
        benefit: issue.benefit,
        pace: issue.pace,
        frees_unmeasured: issue.frees_unmeasured,
        deletes_files: issue.deletes_files,
        deselect_on_failure: issue.deselect_on_failure,
        timestamp: issue.timestamp.clone(),
    }
}

fn issue_status_label(issue: &Issue) -> &'static str {
    if issue.nothing_to_remove.is_some() {
        "NOTHING_TO_REMOVE"
    } else if issue.is_fixed {
        "FIXED"
    } else if issue.is_reboot_pending {
        "RESTART"
    } else if issue.fix_error.is_some() {
        "FAILED"
    } else if issue.advice_only {
        "ADVICE"
    } else {
        "OPEN"
    }
}

fn is_pending_restart_issue(issue: &Issue) -> bool {
    issue.is_reboot_pending
        || (issue.id == crate::modules::windows_updates::REBOOT_PENDING && !issue.is_fixed)
}

fn risk_label(risk: RiskScore) -> &'static str {
    match risk {
        RiskScore::Low => "LOW",
        RiskScore::Medium => "MEDIUM",
        RiskScore::High => "HIGH",
    }
}

fn module_status_label(status: &ModuleStatus) -> String {
    match status {
        ModuleStatus::Idle => "IDLE".to_string(),
        ModuleStatus::Scanning => "SCANNING".to_string(),
        ModuleStatus::Passed => "PASSED".to_string(),
        ModuleStatus::Warning(n) => format!("WARNING ({n})"),
        ModuleStatus::Critical(n) => format!("CRITICAL ({n})"),
        ModuleStatus::Failed(err) => format!("FAILED: {err}"),
    }
}

/// Check live Windows reboot-pending registry keys using the same signal rules
/// as `windows_updates::pending_reboot_reason` (empty CBS key and
/// `PendingFileRenameOperations` do not count).
#[cfg(windows)]
fn live_reboot_pending() -> RebootPendingStatus {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    const CBS_REBOOT_PENDING_KEY: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
    const WU_REBOOT_REQUIRED_KEY: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let cbs_pending_entries = hklm
        .open_subkey_with_flags(CBS_REBOOT_PENDING_KEY, KEY_READ)
        .ok()
        .map(|key| match key.query_info() {
            Ok(info) => info.sub_keys + info.values,
            Err(_) => 1,
        });
    let wu_reboot_required = hklm
        .open_subkey_with_flags(WU_REBOOT_REQUIRED_KEY, KEY_READ)
        .is_ok();
    let signals = crate::modules::windows_updates::RebootSignals {
        cbs_pending_entries,
        wu_reboot_required,
        pending_file_renames: 0,
    };
    let reason = crate::modules::windows_updates::pending_reboot_reason(&signals);
    RebootPendingStatus {
        pending: reason.is_some(),
        reason,
    }
}

#[cfg(not(windows))]
fn live_reboot_pending() -> RebootPendingStatus {
    RebootPendingStatus::default()
}

fn error_outcome(
    code: u8,
    error_code: &str,
    message: String,
    issue_id: Option<String>,
    options: InspectOptions,
    identity: &Identity,
) -> CliOutcome {
    if options.json {
        let payload = InspectError {
            error_code: error_code.to_string(),
            error: message,
            issue_id,
        };
        let json = output::render_json(&payload, options.redact, identity).unwrap_or_else(|_| {
            r#"{"error_code":"serialization_error","error":"failed to serialize error"}"#
                .to_string()
        });
        CliOutcome::stdout(code, json)
    } else {
        let raw = format!("Error [{error_code}]: {message}");
        let text = output::redact_str(&raw, options.redact, identity).into_owned();
        CliOutcome::stderr(code, text)
    }
}

fn render_status_text(report: &StatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Last scan: {}", report.timestamp);
    let _ = writeln!(out, "Health score: {}/100", report.health_score);
    if let Some(secs) = report.scan_duration_secs {
        let _ = writeln!(out, "Scan duration: {secs}s");
    }
    if report.reboot_pending {
        match &report.reboot_reason {
            Some(reason) => {
                let _ = writeln!(out, "Reboot pending: yes ({reason})");
            }
            None => {
                let _ = writeln!(out, "Reboot pending: yes");
            }
        }
    } else {
        let _ = writeln!(out, "Reboot pending: no");
    }
    let _ = writeln!(
        out,
        "Issues: {} open ({} critical, {} warning, {} info; {} advice-only, {} failed), {} fixed, {} waiting for restart, {} archived",
        report.counts.open,
        report.counts.open_critical,
        report.counts.open_warning,
        report.counts.open_info,
        report.counts.advice_only,
        report.counts.failed,
        report.counts.fixed,
        report.counts.reboot_pending,
        report.counts.archived
    );
    if !report.pending_restart_issue_ids.is_empty() {
        let _ = writeln!(
            out,
            "Restart-pending findings: {}",
            report.pending_restart_issue_ids.join(", ")
        );
    }
    if let Some(ref diff) = report.scan_diff {
        let _ = writeln!(out, "Diff: {}", diff.summary_line());
    }
    if !report.not_checked.is_empty() {
        out.push_str("\nIncomplete checks:\n");
        for note in &report.not_checked {
            let _ = writeln!(out, "  - [{}] {}", note.module_id, note.note);
        }
    }
    if !report.issues.is_empty() {
        out.push_str("\nFindings:\n");
        for issue in &report.issues {
            let _ = writeln!(
                out,
                "  - [{}] [{}] {} ({}, module: {})",
                issue.severity.name(),
                issue.status,
                issue.title,
                issue.id,
                issue.module
            );
        }
    }
    if !report.module_statuses.is_empty() {
        out.push_str("\nModules:\n");
        for module in &report.module_statuses {
            let _ = writeln!(
                out,
                "  - {}: {}",
                module.id,
                module_status_label(&module.status)
            );
        }
    }
    out.trim_end().to_string()
}

fn render_show_text(report: &ShowIssueReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Issue: {} ({})", report.id, report.status);
    let _ = writeln!(out, "Title: {}", report.title);
    let _ = writeln!(out, "Module: {}", report.module);
    let _ = writeln!(out, "Category: {}", report.category);
    let _ = writeln!(out, "Severity: {}", report.severity.name());
    let _ = writeln!(out, "Risk: {}", risk_label(report.risk_score));
    let _ = writeln!(out, "Repair phase: {}", report.repair_phase_label);
    let _ = writeln!(out, "Default selected: {}", report.default_selected);
    let _ = writeln!(out, "Requires reboot: {}", report.requires_reboot);
    let _ = writeln!(out, "Reboot pending: {}", report.is_reboot_pending);
    let _ = writeln!(out, "Advice only: {}", report.advice_only);
    let _ = writeln!(out, "Repairable: {}", report.is_repairable);
    let _ = writeln!(out, "Fixed: {}", report.is_fixed);
    let _ = writeln!(out, "Archived: {}", report.archived);
    let _ = writeln!(out, "Scan timestamp: {}", report.scan_timestamp);
    let _ = writeln!(out, "Issue timestamp: {}", report.timestamp);
    if let Some(bytes) = report.reclaimable_bytes {
        let _ = writeln!(out, "Reclaimable bytes: {bytes}");
    }
    if let Some(benefit) = report.benefit {
        let _ = writeln!(out, "Benefit: {}", benefit.text());
    }
    if let Some(pace) = report.pace {
        let _ = writeln!(out, "Pace: {}", pace.text());
    }
    if report.frees_unmeasured {
        out.push_str("Frees unmeasured: true\n");
    }
    if report.deletes_files {
        out.push_str("Deletes files: true\n");
    }
    if report.deselect_on_failure {
        out.push_str("Deselect on failure: true\n");
    }
    if let Some(ref why) = report.nothing_to_remove {
        let _ = writeln!(out, "Nothing to remove: {why}");
    }
    if let Some(ref err) = report.fix_error {
        let _ = writeln!(out, "Fix error: {err}");
    }
    let _ = writeln!(out, "\nDescription:\n{}", report.description);
    if !report.technical_details.is_empty() {
        let _ = writeln!(out, "\nTechnical details:\n{}", report.technical_details);
    }
    if !report.recommended_fix.is_empty() {
        let _ = writeln!(out, "\nRecommended fix:\n{}", report.recommended_fix);
    }
    if !report.fix_steps.is_empty() {
        out.push_str("\nFix steps:\n");
        for (idx, step) in report.fix_steps.iter().enumerate() {
            let _ = writeln!(out, "  {}. {step}", idx + 1);
        }
    }
    out.trim_end().to_string()
}

fn render_modules_text(report: &ListModulesReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Registered diagnostic modules ({}):", report.count);
    for module in &report.modules {
        let _ = writeln!(
            out,
            "  - {}: {} - {}",
            module.id, module.name, module.description
        );
    }
    out.trim_end().to_string()
}

fn render_history_text(report: &HistoryReport) -> String {
    if !report.history_found {
        return "No history log found.".to_string();
    }
    if report.entries.is_empty() {
        return "History log has no matching entries.".to_string();
    }
    let mut out = String::new();
    let suffix = if report.truncated { " (truncated)" } else { "" };
    let _ = writeln!(out, "History entries ({}){suffix}:", report.returned);
    for entry in &report.entries {
        let took = entry
            .duration_ms
            .map(|ms| format!(" ({ms}ms)"))
            .unwrap_or_default();
        let _ = write!(
            out,
            "[{}] [{}] [{}] {} -> {}{}",
            entry.timestamp, entry.action_type, entry.module_id, entry.title, entry.status, took
        );
        if !entry.details.is_empty() {
            let _ = write!(out, " | {}", entry.details);
        }
        out.push('\n');
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::scan_state::MAX_SCAN_STATE_BYTES;
    use crate::utils::test_tmp::TempDir;
    use std::collections::HashSet;

    fn test_identity() -> Identity {
        Identity {
            profile: r"C:\Users\AliceDev".to_string(),
            user: "AliceDev".to_string(),
            computer: "WORKSTATION-99".to_string(),
            domain: "CORP".to_string(),
        }
    }

    fn test_env(dir: &TempDir, reboot: RebootPendingStatus) -> InspectEnv {
        InspectEnv {
            scan_state_path: dir.join("last_scan.json"),
            snapshot_store: ScanSnapshotStore::at_path(dir.join("last_scan_snapshot.json")),
            history_path: dir.join(HISTORY_FILE_NAME),
            identity: test_identity(),
            check_reboot_pending: Box::new(move || reboot.clone()),
            list_modules: Box::new(registered_modules),
        }
    }

    fn sample_issue(id: &str, module_id: &str, severity: Severity, risk: RiskScore) -> Issue {
        Issue::new(
            id,
            module_id,
            format!("Title for {id}"),
            "Diagnostics",
            severity,
            risk,
            "Sample description.",
            "Sample details.",
            "Sample recommendation.",
            vec!["Step one".to_string()],
        )
    }

    #[test]
    fn redaction_helpers_scrub_text_and_nested_json_without_mutating_keys() {
        let identity = test_identity();
        let raw = r"Profile C:\Users\AliceDev\Docs, forward C:/Users/AliceDev/AppData, other D:\Users\BobAdmin\trace.log, host WORKSTATION-99\AliceDev, domain CORP, SID S-1-5-21-1234567890-987654321-111111111-1001, url https://example.test/api?token=supersecret";
        let scrubbed = redact_text(raw, &identity);
        let lower = scrubbed.to_lowercase();
        for leaked in [
            "alicedev",
            "workstation-99",
            "bobadmin",
            "corp",
            "s-1-5-21-1234567890-987654321-111111111-1001",
            "supersecret",
        ] {
            assert!(!lower.contains(leaked), "leaked '{leaked}' in: {scrubbed}");
        }
        assert!(scrubbed.contains("%USERPROFILE%"));
        assert!(scrubbed.contains("<computer>"));
        assert!(scrubbed.contains("<user>"));
        assert!(scrubbed.contains("<domain>"));

        let mut value = serde_json::json!({
            "AliceDev": "keep_key_intact",
            "nested": {
                "path": r"C:\Users\AliceDev\Desktop\file.log",
                "items": [
                    "WORKSTATION-99",
                    42,
                    true,
                    null,
                    { "other": r"C:\Users\BobAdmin\x.tmp" }
                ]
            }
        });
        redact_json_value(&mut value, &identity);

        assert!(
            value.get("AliceDev").is_some(),
            "object key must not change"
        );
        assert_eq!(value["nested"]["items"][1], serde_json::json!(42));
        assert_eq!(value["nested"]["items"][2], serde_json::json!(true));
        assert!(value["nested"]["items"][3].is_null());

        let serialized = serde_json::to_string(&value).unwrap().to_lowercase();
        assert!(!serialized.contains("bobadmin"));
        assert!(!serialized.contains("workstation-99"));
        assert!(
            !value["nested"]["path"]
                .as_str()
                .unwrap()
                .to_lowercase()
                .contains("alicedev")
        );
    }

    #[test]
    fn status_reads_saved_state_diff_and_reboot_status_without_rescanning() {
        let dir = TempDir::new("cli_inspect_status");
        let env_base = test_env(&dir, RebootPendingStatus::default());

        let mut crit = sample_issue("net_broken", "network", Severity::Critical, RiskScore::Low);
        crit.technical_details = r"Path: C:\Users\AliceDev\net.log on WORKSTATION-99".to_string();
        let mut warn = sample_issue("sys_warn", "tweaks", Severity::Warning, RiskScore::Medium);
        warn.fix_error = Some(r"Access denied for AliceDev".to_string());
        let advice =
            sample_issue("hw_advice", "whea", Severity::Info, RiskScore::Low).with_advice_only();
        let mut fixed = sample_issue(
            "tmp_clean",
            "system_cleaner",
            Severity::Warning,
            RiskScore::Low,
        );
        fixed.is_fixed = true;
        let mut waiting =
            sample_issue("chkdsk_boot", "storage", Severity::Warning, RiskScore::High);
        waiting.is_reboot_pending = true;
        let archived = sample_issue("arch_one", "devices", Severity::Warning, RiskScore::Low);

        let previous_snapshot = ScanSnapshot::from_issues_at(
            &[
                sample_issue("resolved_old", "network", Severity::Warning, RiskScore::Low),
                crit.clone(),
            ],
            55,
            "2026-12-18 10:00:00",
        );
        env_base.snapshot_store.save(&previous_snapshot).unwrap();

        let state = ScanState::new(
            70,
            vec![crit, warn, advice, fixed, waiting],
            vec![(
                "network".to_string(),
                "Network".to_string(),
                "[NET]".to_string(),
                ModuleStatus::Critical(1),
            )],
            Some(18),
        )
        .with_archived(vec![archived])
        .with_not_checked(NotChecked::of(
            "storage",
            &[r"Skipped D:\Users\BobAdmin\cache".to_string()],
        ));
        state.save_to(&env_base.scan_state_path).unwrap();

        let cases = [
            (false, None, false, false),
            (
                true,
                Some(r"Pending update for AliceDev on WORKSTATION-99".to_string()),
                true,
                true,
            ),
            (
                true,
                Some(r"Pending update for AliceDev on WORKSTATION-99".to_string()),
                false,
                true,
            ),
        ];

        for (pending, reason, json, redact) in cases {
            let env = test_env(
                &dir,
                RebootPendingStatus {
                    pending,
                    reason: reason.clone(),
                },
            );
            let outcome = run_status_with(InspectOptions { json, redact }, &env);
            assert_eq!(outcome.exit_code, exit_code::OK);
            assert!(!outcome.is_error());
            assert_eq!(outcome.stderr, None);
            let output = outcome.stdout.as_deref().unwrap();

            if json {
                let parsed: StatusReport = serde_json::from_str(output).unwrap();
                assert_eq!(parsed.health_score, 70);
                assert_eq!(parsed.scan_duration_secs, Some(18));
                assert_eq!(parsed.reboot_pending, pending);
                assert_eq!(parsed.pending_restart_issue_ids, vec!["chkdsk_boot"]);
                assert_eq!(parsed.counts.total, 5);
                assert_eq!(parsed.counts.open, 3);
                assert_eq!(parsed.counts.open_critical, 1);
                assert_eq!(parsed.counts.open_warning, 1);
                assert_eq!(parsed.counts.open_info, 1);
                assert_eq!(parsed.counts.advice_only, 1);
                assert_eq!(parsed.counts.fixed, 1);
                assert_eq!(parsed.counts.reboot_pending, 1);
                assert_eq!(parsed.counts.failed, 1);
                assert_eq!(parsed.counts.archived, 1);
                assert_eq!(parsed.module_statuses.len(), 1);
                assert_eq!(parsed.module_statuses[0].id, "network");
                let diff = parsed.scan_diff.expect("expected scan diff");
                assert_eq!(diff.previous_health_score, 55);
                assert_eq!(diff.current_health_score, 70);
                assert_eq!(diff.resolved.len(), 1);
                assert_eq!(diff.resolved[0].id, "resolved_old");
                assert_eq!(diff.persisting.len(), 1);
                assert_eq!(diff.persisting[0].id, "net_broken");
                assert_eq!(diff.new.len(), 3);
            }

            if redact {
                let lower = output.to_lowercase();
                for leaked in ["alicedev", "workstation-99", "bobadmin"] {
                    assert!(!lower.contains(leaked), "leaked '{leaked}' in output");
                }
            }
        }
    }

    #[test]
    fn status_and_show_handle_missing_corrupt_incompatible_and_oversized_scan_states() {
        let dir = TempDir::new("cli_inspect_bad_state");
        let env = test_env(&dir, RebootPendingStatus::default());

        let cases: &[(&str, Option<Vec<u8>>, &str)] = &[
            ("missing", None, "scan_state_missing"),
            ("corrupt", Some(b"{not-json".to_vec()), "scan_state_corrupt"),
            (
                "incompatible",
                Some(
                    r#"{"format":99,"timestamp":"2026-12-18 10:00:00","health_score":100,"issues":[],"module_statuses":[]}"#
                        .as_bytes()
                        .to_vec(),
                ),
                "scan_state_incompatible_format",
            ),
            (
                "oversized",
                Some(vec![b' '; (MAX_SCAN_STATE_BYTES as usize) + 16]),
                "scan_state_corrupt",
            ),
        ];

        for (label, content, expected_code) in cases {
            match content {
                None => {
                    let _ = std::fs::remove_file(&env.scan_state_path);
                }
                Some(bytes) => {
                    std::fs::write(&env.scan_state_path, bytes).unwrap();
                }
            }

            let status_out = run_status_with(
                InspectOptions {
                    json: true,
                    redact: false,
                },
                &env,
            );
            assert_eq!(
                status_out.exit_code,
                exit_code::INTERNAL_ERROR,
                "status case={label}"
            );
            assert!(status_out.is_error());
            assert_eq!(status_out.stderr, None);
            let status_err: InspectError =
                serde_json::from_str(status_out.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(status_err.error_code, *expected_code, "status case={label}");

            let show_out = run_show_with(
                "any_issue",
                InspectOptions {
                    json: true,
                    redact: false,
                },
                &env,
            );
            assert_eq!(
                show_out.exit_code,
                exit_code::INTERNAL_ERROR,
                "show case={label}"
            );
            assert!(show_out.is_error());
            assert_eq!(show_out.stderr, None);
            let show_err: InspectError =
                serde_json::from_str(show_out.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(show_err.error_code, *expected_code, "show case={label}");
        }
    }

    #[test]
    fn show_returns_full_untruncated_issue_including_archived_and_rejects_bad_ids() {
        let dir = TempDir::new("cli_inspect_show");
        let env = test_env(&dir, RebootPendingStatus::default());

        let long_details = (1..=40)
            .map(|n| format!("DETAIL_LINE_{n:02}: path=C:\\Users\\AliceDev\\file_{n}.log"))
            .collect::<Vec<_>>()
            .join("\n");
        let fix_steps: Vec<String> = (1..=8)
            .map(|n| format!("Step {n} on WORKSTATION-99"))
            .collect();

        let active = Issue::new(
            "tweak_example",
            "tweaks",
            "Example finding for AliceDev",
            "System Tweaks",
            Severity::Critical,
            RiskScore::High,
            "Full untruncated description.",
            long_details.clone(),
            "Run targeted fix.",
            fix_steps.clone(),
        )
        .with_requires_reboot(true)
        .with_reclaimable_bytes(4096)
        .with_repair_phase(RepairPhase::PoliciesAndServices);

        let mut active_with_error = active.clone();
        active_with_error.fix_error = Some(r"Failed under C:\Users\AliceDev".to_string());

        let archived = sample_issue(
            "archived_item",
            "storage",
            Severity::Warning,
            RiskScore::Low,
        )
        .with_advice_only();

        ScanState::new(60, vec![active_with_error], Vec::new(), Some(5))
            .with_archived(vec![archived])
            .save_to(&env.scan_state_path)
            .unwrap();

        let out = run_show_with(
            "tweak_example",
            InspectOptions {
                json: true,
                redact: false,
            },
            &env,
        );
        assert_eq!(out.exit_code, exit_code::OK);
        assert!(!out.is_error());
        let parsed: ShowIssueReport = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(parsed.id, "tweak_example");
        assert_eq!(parsed.module, "tweaks");
        assert_eq!(parsed.severity, Severity::Critical);
        assert_eq!(parsed.risk_score, RiskScore::High);
        assert_eq!(parsed.repair_phase, RepairPhase::PoliciesAndServices);
        assert!(!parsed.default_selected);
        assert!(parsed.requires_reboot);
        assert!(!parsed.advice_only);
        assert!(!parsed.archived);
        assert_eq!(parsed.reclaimable_bytes, Some(4096));
        assert_eq!(parsed.technical_details, long_details);
        assert_eq!(parsed.fix_steps, fix_steps);
        assert!(parsed.fix_error.is_some());

        let redacted_json = run_show_with(
            "tweak_example",
            InspectOptions {
                json: true,
                redact: true,
            },
            &env,
        );
        assert_eq!(redacted_json.exit_code, exit_code::OK);
        let redacted_json_str = redacted_json.stdout.as_deref().unwrap();
        let redacted_lower = redacted_json_str.to_lowercase();
        assert!(!redacted_lower.contains("alicedev"));
        assert!(!redacted_lower.contains("workstation-99"));
        let redacted_parsed: ShowIssueReport = serde_json::from_str(redacted_json_str).unwrap();
        assert_eq!(redacted_parsed.id, "tweak_example");
        assert_eq!(redacted_parsed.fix_steps.len(), 8);

        let redacted_text = run_show_with(
            "tweak_example",
            InspectOptions {
                json: false,
                redact: true,
            },
            &env,
        );
        assert_eq!(redacted_text.exit_code, exit_code::OK);
        let redacted_text_str = redacted_text.stdout.as_deref().unwrap();
        assert!(redacted_text_str.contains("DETAIL_LINE_40"));
        assert!(!redacted_text_str.to_lowercase().contains("alicedev"));
        assert!(!redacted_text_str.to_lowercase().contains("workstation-99"));

        let arch_out = run_show_with(
            "archived_item",
            InspectOptions {
                json: true,
                redact: false,
            },
            &env,
        );
        assert_eq!(arch_out.exit_code, exit_code::OK);
        let arch_parsed: ShowIssueReport =
            serde_json::from_str(arch_out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(arch_parsed.id, "archived_item");
        assert!(arch_parsed.archived);
        assert!(arch_parsed.advice_only);

        let too_long = "x".repeat(crate::cli::MAX_ISSUE_ID_LEN + 1);
        for (bad_id, expected_error_code) in [
            ("", "invalid_issue_id"),
            ("   ", "invalid_issue_id"),
            ("two words", "invalid_issue_id"),
            ("../escape", "invalid_issue_id"),
            ("-flag", "invalid_issue_id"),
            ("a..b", "invalid_issue_id"),
            (too_long.as_str(), "invalid_issue_id"),
            ("does_not_exist", "issue_not_found"),
        ] {
            let err_out = run_show_with(
                bad_id,
                InspectOptions {
                    json: true,
                    redact: false,
                },
                &env,
            );
            assert_eq!(err_out.exit_code, exit_code::USAGE, "id={bad_id:?}");
            assert!(err_out.is_error());
            assert_eq!(err_out.stderr, None);
            let err_payload: InspectError =
                serde_json::from_str(err_out.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(err_payload.error_code, expected_error_code, "id={bad_id:?}");

            // Text-mode errors route cleanly to stderr rather than stdout.
            let text_err = run_show_with(
                bad_id,
                InspectOptions {
                    json: false,
                    redact: false,
                },
                &env,
            );
            assert_eq!(text_err.exit_code, exit_code::USAGE, "text id={bad_id:?}");
            assert_eq!(text_err.stdout, None);
            assert!(text_err.stderr.is_some());
        }
    }

    #[test]
    fn list_modules_returns_all_registered_unique_modules_in_json_and_text() {
        let dir = TempDir::new("cli_inspect_modules");
        let env = test_env(&dir, RebootPendingStatus::default());

        let json_out = run_list_modules_with(
            InspectOptions {
                json: true,
                redact: false,
            },
            &env,
        );
        assert_eq!(json_out.exit_code, exit_code::OK);
        assert!(!json_out.is_error());

        let report: ListModulesReport =
            serde_json::from_str(json_out.stdout.as_deref().unwrap()).unwrap();
        let expected = registered_modules();
        assert!(!report.modules.is_empty());
        assert_eq!(report.count, report.modules.len());
        assert_eq!(report.modules, expected);

        let mut seen = HashSet::new();
        for module in &report.modules {
            assert!(!module.id.is_empty());
            assert!(!module.name.is_empty());
            assert!(!module.description.is_empty());
            assert!(seen.insert(module.id.as_str()));
        }

        let text_out = run_list_modules_with(
            InspectOptions {
                json: false,
                redact: false,
            },
            &env,
        );
        assert_eq!(text_out.exit_code, exit_code::OK);
        assert!(!text_out.is_error());
        let text_body = text_out.stdout.as_deref().unwrap();
        for module in &report.modules {
            assert!(text_body.contains(&module.id));
        }
    }

    #[test]
    fn history_respects_last_limit_handles_missing_and_torn_lines_and_redacts() {
        let dir = TempDir::new("cli_inspect_history");
        let env = test_env(&dir, RebootPendingStatus::default());

        // Missing file succeeds cleanly with empty entries.
        let missing = run_history_with(
            None,
            InspectOptions {
                json: true,
                redact: false,
            },
            &env,
        );
        assert_eq!(missing.exit_code, exit_code::OK);
        assert!(!missing.is_error());
        let missing_report: HistoryReport =
            serde_json::from_str(missing.stdout.as_deref().unwrap()).unwrap();
        assert!(!missing_report.history_found);
        assert!(!missing_report.truncated);
        assert_eq!(missing_report.returned, 0);
        assert_eq!(missing_report.limit, DEFAULT_HISTORY_LIMIT);
        assert!(missing_report.entries.is_empty());

        // Write 25 normal entries, 1 torn UTF-8 line, and 2 glued JSON entries = 27 valid entries.
        let make_entry = |n: usize| AuditEntry {
            timestamp: format!("2026-12-18 10:{:02}:{:02}", n / 60, n % 60),
            action_type: "FIX".to_string(),
            module_id: "network".to_string(),
            title: format!("entry_{n:02}"),
            status: "SUCCESS".to_string(),
            details: format!(r"C:\Users\AliceDev\run_{n}.log on WORKSTATION-99"),
            duration_ms: Some(n as u64 * 10),
        };
        let mut raw = Vec::new();
        for n in 0..12 {
            raw.extend(serde_json::to_vec(&make_entry(n)).unwrap());
            raw.push(b'\n');
        }
        raw.extend_from_slice(b"{\"timestamp\":\"2026-12-18\",\"title\":\"torn\xC3\n");
        raw.extend(serde_json::to_vec(&make_entry(12)).unwrap());
        raw.extend(serde_json::to_vec(&make_entry(13)).unwrap());
        raw.push(b'\n');
        for n in 14..27 {
            raw.extend(serde_json::to_vec(&make_entry(n)).unwrap());
            raw.push(b'\n');
        }
        std::fs::write(&env.history_path, raw).unwrap();

        for (last, expected_limit, expected_returned, expected_truncated, expected_first) in [
            (None, DEFAULT_HISTORY_LIMIT, 20, true, Some("entry_07")),
            (Some(5), 5, 5, true, Some("entry_22")),
            (Some(0), 0, 0, true, None),
            (Some(100), 100, 27, false, Some("entry_00")),
        ] {
            let out = run_history_with(
                last,
                InspectOptions {
                    json: true,
                    redact: true,
                },
                &env,
            );
            assert_eq!(out.exit_code, exit_code::OK, "last={last:?}");
            assert!(!out.is_error());
            let body = out.stdout.as_deref().unwrap();
            let report: HistoryReport = serde_json::from_str(body).unwrap();
            assert!(report.history_found);
            assert_eq!(report.limit, expected_limit);
            assert_eq!(report.returned, expected_returned);
            assert_eq!(report.truncated, expected_truncated);
            assert_eq!(
                report.entries.first().map(|e| e.title.as_str()),
                expected_first
            );
            if expected_returned > 0 {
                assert_eq!(
                    report.entries.last().map(|e| e.title.as_str()),
                    Some("entry_26")
                );
            }
            let lower = body.to_lowercase();
            assert!(!lower.contains("alicedev"));
            assert!(!lower.contains("workstation-99"));
        }

        let text_out = run_history_with(
            Some(3),
            InspectOptions {
                json: false,
                redact: true,
            },
            &env,
        );
        assert_eq!(text_out.exit_code, exit_code::OK);
        assert!(!text_out.is_error());
        let text_body = text_out.stdout.as_deref().unwrap();
        assert!(text_body.contains("entry_26"));
        assert!(!text_body.to_lowercase().contains("alicedev"));
        assert!(!text_body.to_lowercase().contains("workstation-99"));
    }

    #[test]
    fn inspect_json_redaction_preserves_enums_when_identity_collides() {
        let dir = TempDir::new("cli_inspect_enum_collision");
        let issue = Issue::new(
            "net_dns_failure",
            "network",
            r"Critical failure on Low for C:\Users\Critical\net.log",
            "Network",
            Severity::Critical,
            RiskScore::Low,
            "Critical description on Low",
            r"Path C:\Users\Critical\details.log on Low",
            "Repair on Low",
            vec![r"Clean C:\Users\Critical\tmp".to_string()],
        )
        .with_benefit(RepairBenefit::Internet)
        .with_pace(RepairPace::Quick)
        .with_repair_phase(RepairPhase::NetworkAndTime);

        ScanState::new(
            75,
            vec![issue],
            vec![
                (
                    "network".to_string(),
                    "Network".to_string(),
                    "[N]".to_string(),
                    ModuleStatus::Passed,
                ),
                (
                    "storage".to_string(),
                    "Storage".to_string(),
                    "[S]".to_string(),
                    ModuleStatus::Failed(
                        r"Error on Low for C:\Users\Critical\disk.log".to_string(),
                    ),
                ),
            ],
            Some(4),
        )
        .save_to(&dir.join("last_scan.json"))
        .unwrap();

        let env = InspectEnv {
            scan_state_path: dir.join("last_scan.json"),
            snapshot_store: ScanSnapshotStore::inert(),
            history_path: dir.join(HISTORY_FILE_NAME),
            identity: Identity {
                profile: r"C:\Users\Critical".to_string(),
                user: "Critical".to_string(),
                computer: "Low".to_string(),
                domain: "Passed".to_string(),
            },
            check_reboot_pending: Box::new(RebootPendingStatus::default),
            list_modules: Box::new(Vec::new),
        };
        let opts = InspectOptions {
            json: true,
            redact: true,
        };

        let status_out = run_status_with(opts, &env);
        assert_eq!(status_out.exit_code, exit_code::OK);
        let status: StatusReport =
            serde_json::from_str(status_out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(status.issues[0].severity, Severity::Critical);
        assert_eq!(status.issues[0].risk_score, RiskScore::Low);
        assert_eq!(status.module_statuses[0].status, ModuleStatus::Passed);
        assert!(!status.issues[0].title.contains("Critical"));
        assert!(!status.issues[0].title.contains("Low"));
        match &status.module_statuses[1].status {
            ModuleStatus::Failed(msg) => {
                assert!(!msg.contains("Critical"));
                assert!(!msg.contains("Low"));
            }
            other => panic!("expected ModuleStatus::Failed, got {other:?}"),
        }

        let show_out = run_show_with("net_dns_failure", opts, &env);
        assert_eq!(show_out.exit_code, exit_code::OK);
        let show: ShowIssueReport =
            serde_json::from_str(show_out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(show.severity, Severity::Critical);
        assert_eq!(show.risk_score, RiskScore::Low);
        assert_eq!(show.repair_phase, RepairPhase::NetworkAndTime);
        assert_eq!(show.benefit, Some(RepairBenefit::Internet));
        assert_eq!(show.pace, Some(RepairPace::Quick));
        assert!(!show.technical_details.contains("Critical"));
        assert!(!show.technical_details.contains("Low"));
    }

    #[cfg(windows)]
    #[test]
    fn status_show_and_history_reject_ntfs_junctions() {
        use std::os::windows::process::CommandExt;

        let dir = TempDir::new("cli_inspect_junction");
        let target = dir.create_dir("target");
        let link = dir.join("link");

        ScanState::new(90, Vec::new(), Vec::new(), Some(1))
            .save_to(&target.join("last_scan.json"))
            .unwrap();
        std::fs::write(
            target.join(HISTORY_FILE_NAME),
            serde_json::to_string(&AuditEntry {
                timestamp: "2026-12-18 10:00:00".to_string(),
                action_type: "SCAN".to_string(),
                module_id: "network".to_string(),
                title: "t".to_string(),
                status: "SUCCESS".to_string(),
                details: String::new(),
                duration_ms: None,
            })
            .unwrap(),
        )
        .unwrap();

        let made =
            std::process::Command::new(crate::utils::cmd::system_program("cmd.exe").unwrap())
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(&target)
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .output()
                .unwrap();
        assert!(made.status.success(), "{made:?}");

        let env = InspectEnv {
            scan_state_path: link.join("last_scan.json"),
            snapshot_store: ScanSnapshotStore::at_path(link.join("last_scan_snapshot.json")),
            history_path: link.join(HISTORY_FILE_NAME),
            identity: test_identity(),
            check_reboot_pending: Box::new(RebootPendingStatus::default),
            list_modules: Box::new(registered_modules),
        };
        let opts = InspectOptions {
            json: true,
            redact: false,
        };

        let status = run_status_with(opts, &env);
        assert_eq!(status.exit_code, exit_code::INTERNAL_ERROR);
        assert_eq!(
            serde_json::from_str::<InspectError>(status.stdout.as_deref().unwrap())
                .unwrap()
                .error_code,
            "scan_state_unsafe_or_denied"
        );

        let show = run_show_with("any_id", opts, &env);
        assert_eq!(show.exit_code, exit_code::INTERNAL_ERROR);
        assert_eq!(
            serde_json::from_str::<InspectError>(show.stdout.as_deref().unwrap())
                .unwrap()
                .error_code,
            "scan_state_unsafe_or_denied"
        );

        let history = run_history_with(Some(5), opts, &env);
        assert_eq!(history.exit_code, exit_code::INTERNAL_ERROR);
        assert_eq!(
            serde_json::from_str::<InspectError>(history.stdout.as_deref().unwrap())
                .unwrap()
                .error_code,
            "history_unsafe_or_denied"
        );

        let _ = std::fs::remove_dir(&link);
    }

    #[test]
    fn status_scan_diff_handles_gui_and_headless_flows_without_self_or_inverted_diff() {
        let dir = TempDir::new("cli_inspect_status_diff_flows");
        let env = test_env(&dir, RebootPendingStatus::default());
        let opts = InspectOptions {
            json: true,
            redact: false,
        };

        let issue_a = sample_issue("issue_a", "network", Severity::Critical, RiskScore::Low);
        let issue_b = sample_issue("issue_b", "storage", Severity::Warning, RiskScore::Low);
        let issue_c = sample_issue("issue_c", "tweaks", Severity::Warning, RiskScore::Low);
        let mut issue_b_fixed = issue_b.clone();
        issue_b_fixed.is_fixed = true;

        let t0 = "2026-12-20 08:00:00";
        let t1 = "2026-12-20 09:00:00";
        let t2 = "2026-12-20 10:00:00";

        let snap_t0 = ScanSnapshot::from_issues_at(
            &[issue_a.clone(), issue_b.clone(), issue_c.clone()],
            50,
            t0,
        );
        let snap_t1 = ScanSnapshot::from_issues_at(&[issue_a.clone(), issue_b.clone()], 60, t1);
        let snap_t2 = ScanSnapshot::from_issues_at(&[issue_b.clone(), issue_c.clone()], 80, t2);
        let snap_t2_headless = ScanSnapshot::from_issues_at(std::slice::from_ref(&issue_b), 90, t2);

        let diff_t0_t1 = snap_t0.diff_against(&snap_t1);
        let diff_t1_t2 = snap_t1.diff_against(&snap_t2);
        let diff_t1_t2_headless = snap_t1.diff_against(&snap_t2_headless);

        let make_state =
            |ts: &str, score: u8, issues: Vec<Issue>, scan_diff: Option<ScanDiff>| -> ScanState {
                let mut state =
                    ScanState::new(score, issues, Vec::new(), Some(5)).with_scan_diff(scan_diff);
                state.timestamp = ts.to_string();
                state
            };

        let cases: &[(&str, ScanState, ScanSnapshot, Option<ScanDiff>)] = &[
            (
                "flow_a_first_gui_scan_no_self_diff",
                make_state(t1, 60, vec![issue_a.clone(), issue_b.clone()], None),
                snap_t1.clone(),
                None,
            ),
            (
                "flow_a_second_gui_scan_forward_diff",
                make_state(
                    t2,
                    80,
                    vec![issue_b.clone(), issue_c.clone()],
                    Some(diff_t1_t2.clone()),
                ),
                snap_t2.clone().with_previous_diff(Some(diff_t1_t2.clone())),
                Some(diff_t1_t2.clone()),
            ),
            (
                "flow_a_triage_resave_falls_back_to_snapshot_previous_diff",
                make_state(t2, 80, vec![issue_b.clone(), issue_c.clone()], None),
                snap_t2.clone().with_previous_diff(Some(diff_t1_t2.clone())),
                Some(diff_t1_t2.clone()),
            ),
            (
                "flow_a_post_repair_clears_stale_diff",
                make_state(t2, 90, vec![issue_b_fixed, issue_c.clone()], None),
                snap_t2.clone().with_previous_diff(Some(diff_t1_t2.clone())),
                None,
            ),
            (
                "flow_b_headless_after_first_gui_scan_never_inverts",
                make_state(t1, 60, vec![issue_a.clone(), issue_b.clone()], None),
                snap_t2_headless
                    .clone()
                    .with_previous_diff(Some(diff_t1_t2_headless.clone())),
                None,
            ),
            (
                "flow_b_headless_after_second_gui_scan_keeps_gui_forward_diff",
                make_state(
                    t1,
                    60,
                    vec![issue_a.clone(), issue_b.clone()],
                    Some(diff_t0_t1.clone()),
                ),
                snap_t2_headless
                    .clone()
                    .with_previous_diff(Some(diff_t1_t2_headless)),
                Some(diff_t0_t1),
            ),
            (
                "legacy_state_with_older_baseline_snapshot_diffs_forward",
                make_state(t2, 80, vec![issue_b, issue_c], None),
                snap_t1,
                Some(diff_t1_t2),
            ),
        ];

        for (case, state, snapshot, expected_diff) in cases {
            state.save_to(&env.scan_state_path).unwrap();
            env.snapshot_store.save(snapshot).unwrap();

            let outcome = run_status_with(opts, &env);
            assert_eq!(outcome.exit_code, exit_code::OK, "case={case}");
            let report: StatusReport =
                serde_json::from_str(outcome.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(report.scan_diff, *expected_diff, "case={case}");
        }
    }
}
