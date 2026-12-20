//! Targeted single- and multi-ID headless repair execution (`--fix`).
//!
//! All execution flows through WinMedic's existing seams (`DiagnosticEngine`,
//! `RestorePointService`, `AuditLogger`, `AppConfig`, and `Identity`) so unit
//! tests run deterministically with zero real OS side effects, restore points,
//! or host filesystem/registry mutations.
//!
//! Neither `last_scan.json` nor `last_scan_snapshot.json` is ever written here,
//! so targeted repairs and `--verify` module re-scans never overwrite the
//! full-scan baseline.

use crate::config::AppConfig;
use crate::engine::exit_code;
use crate::engine::issue::{Issue, RepairPhase, RiskScore};
use crate::engine::runner::{
    DiagnosticEngine, ModuleFilter, RepairEvent, RepairOptions, ScanEvent,
};
use crate::modules::{DiagnosticModule, Repaired};
use crate::utils::crash_report::Identity;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

/// Maximum accepted length for a single issue ID passed to `--fix`.
pub const MAX_FIX_ID_LEN: usize = 128;

/// Windows registry hive prefixes recognized when previewing referenced keys.
const REGISTRY_HIVE_PREFIXES: &[&str] = &[
    r"HKEY_LOCAL_MACHINE\",
    r"HKEY_CURRENT_USER\",
    r"HKEY_CLASSES_ROOT\",
    r"HKEY_USERS\",
    r"HKEY_CURRENT_CONFIG\",
    r"HKLM\",
    r"HKCU\",
    r"HKCR\",
    r"HKU\",
    r"HKCC\",
];

/// Options controlling a targeted `--fix` CLI execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliFixOptions {
    /// Raw values passed via one or more `--fix <id1,id2,...>` flags.
    pub raw_fix_ids: Vec<String>,
    /// Preview repair steps and metadata without changing anything (`--dry-run`).
    pub dry_run: bool,
    /// Skip creating a pre-repair VSS restore point (`--no-vss`).
    pub no_vss: bool,
    /// Explicitly allow repairing `RiskScore::High` findings (`--allow-high-risk`).
    pub allow_high_risk: bool,
    /// Re-scan only affected module(s) after live repairs to verify resolution (`--verify`).
    pub verify: bool,
    /// Emit structured JSON instead of human-readable text (`--json`).
    pub json: bool,
    /// Scrub usernames, hostnames, profile paths, SIDs, and URL secrets (`--redact`).
    pub redact: bool,
}

/// External dependencies injected into [`run_targeted_fix_with`].
///
/// The caller owns wiring production seams (e.g. `RestorePointService::real()`
/// and `AuditLogger::real()` inside `src/cli.rs`) versus inert/mock seams in
/// tests.
pub struct CliFixEnv {
    pub config: AppConfig,
    pub engine: Arc<DiagnosticEngine>,
    pub cancel: CancellationToken,
    /// Optional pre-scanned issues. When `None` (production default), the
    /// runner scans `engine` directly so repairs always act on live state
    /// rather than a stale or tampered cached scan file.
    pub initial_issues: Option<Vec<Issue>>,
    /// Wait for stopped services and pending dismounts after live repairs.
    /// Always `false` in tests; `true` in production.
    pub restart_stopped_services: bool,
    /// Privacy identity used when [`CliFixOptions::redact`] is enabled.
    pub identity: Identity,
}

/// Validation failure returned by [`parse_fix_ids`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum FixIdError {
    /// No issue IDs were provided after trimming whitespace.
    Empty,
    /// A comma-separated argument contained an empty segment (e.g. `a,,b` or `a,`).
    EmptySegment { raw: String },
    /// An ID exceeded [`MAX_FIX_ID_LEN`] or contained disallowed characters/patterns.
    Invalid { id: String, reason: String },
}

impl std::fmt::Display for FixIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "--fix requires at least one issue ID."),
            Self::EmptySegment { raw } => {
                write!(f, "--fix contains an empty issue ID segment in '{raw}'.")
            }
            Self::Invalid { id, reason } => write!(f, "Invalid issue ID '{id}': {reason}."),
        }
    }
}

impl std::error::Error for FixIdError {}

/// High-level execution mode recorded in [`CliFixReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliFixMode {
    DryRun,
    Repair,
    Refused,
}

/// Machine-readable reason why a targeted repair request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    InvalidFixId,
    UnknownIssue,
    AdviceOnly,
    HighRiskRequiresApproval,
    AlreadyFixed,
    RebootPending,
    Cancelled,
}

/// One refusal preventing the requested `--fix` batch from running.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalEntry {
    pub issue_id: String,
    pub code: RefusalCode,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_score: Option<RiskScore>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice_only: Option<bool>,
}

/// Dry-run preview item describing one targeted repair in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunPlanItem {
    pub issue_id: String,
    pub module_id: String,
    pub title: String,
    pub risk_score: RiskScore,
    pub repair_phase: RepairPhase,
    pub repair_phase_label: String,
    pub requires_reboot: bool,
    pub requires_allow_high_risk: bool,
    pub deletes_files: bool,
    pub recommended_fix: String,
    pub fix_steps: Vec<String>,
    pub registry_keys: Vec<String>,
    pub backup_targets: Vec<String>,
}

/// Per-issue outcome status after a live targeted repair run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairStatus {
    Fixed,
    NothingToRemove,
    RebootPending,
    Failed,
    SkippedVssMissing,
    Cancelled,
}

/// Structured per-issue result emitted after targeted repair execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixIssueResult {
    pub issue_id: String,
    pub module_id: String,
    pub title: String,
    pub risk_score: RiskScore,
    pub repair_phase: RepairPhase,
    pub repair_status: RepairStatus,
    pub message: String,
    pub reboot_required: bool,
    pub verified_resolved: Option<bool>,
}

/// Recorded failure of a module during initial discovery scan or `--verify` re-scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleFailure {
    pub module_id: String,
    pub error: String,
}

/// Status of the pre-repair VSS restore-point gate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VssStatus {
    pub requested: bool,
    pub success: Option<bool>,
    pub missing_aborted: bool,
    pub message: Option<String>,
}

/// Complete structured report produced by [`run_targeted_fix_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliFixReport {
    pub mode: CliFixMode,
    pub requested_ids: Vec<String>,
    pub dry_run: bool,
    pub verify_requested: bool,
    pub verified_modules: Vec<String>,
    pub vss: VssStatus,
    pub plan: Vec<DryRunPlanItem>,
    pub results: Vec<FixIssueResult>,
    pub refusals: Vec<RefusalEntry>,
    pub failed_modules: Vec<ModuleFailure>,
    pub redacted: bool,
    pub exit_code: u8,
}

/// Return value from [`run_targeted_fix_with`], pairing exit code with both
/// structured data and pre-rendered JSON/text output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliFixOutcome {
    /// Process exit code (`crate::engine::exit_code::*`).
    pub exit_code: u8,
    /// Structured report (already redacted when `options.redact` is `true`).
    pub report: CliFixReport,
    /// Pre-rendered JSON (when `options.json` is `true`) or human-readable text.
    pub output: String,
}

/// Parse one or more `--fix` flag values (each optionally comma-separated).
///
/// Trims whitespace around segments, deduplicates ASCII case-insensitively
/// while preserving first-seen spelling and order, and rejects empty inputs,
/// empty comma segments alongside valid IDs, or syntactically invalid IDs.
pub fn parse_fix_ids<S: AsRef<str>>(raw_values: &[S]) -> Result<Vec<String>, FixIdError> {
    if raw_values.is_empty() {
        return Err(FixIdError::Empty);
    }

    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    let mut empty_segment_raw: Option<String> = None;

    for raw_item in raw_values {
        let raw = raw_item.as_ref();
        for segment in raw.split(',') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                if empty_segment_raw.is_none() {
                    empty_segment_raw = Some(raw.to_string());
                }
                continue;
            }
            validate_single_fix_id(trimmed)?;
            if seen.insert(trimmed.to_ascii_lowercase()) {
                ids.push(trimmed.to_string());
            }
        }
    }

    if ids.is_empty() {
        return Err(FixIdError::Empty);
    }
    if let Some(raw) = empty_segment_raw {
        return Err(FixIdError::EmptySegment { raw });
    }
    Ok(ids)
}

fn validate_single_fix_id(id: &str) -> Result<(), FixIdError> {
    if id.len() > MAX_FIX_ID_LEN {
        return Err(FixIdError::Invalid {
            id: id.to_string(),
            reason: format!("exceeds maximum length of {MAX_FIX_ID_LEN} characters"),
        });
    }
    if id.starts_with('-') {
        return Err(FixIdError::Invalid {
            id: id.to_string(),
            reason: "must not start with '-'".to_string(),
        });
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(FixIdError::Invalid {
            id: id.to_string(),
            reason: "must not contain leading/trailing dots or '..'".to_string(),
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(FixIdError::Invalid {
            id: id.to_string(),
            reason: "only ASCII letters, digits, '_', '-', and '.' are allowed".to_string(),
        });
    }
    Ok(())
}

/// Execute targeted single- or multi-ID repair (or `--dry-run` preview) using
/// the injected seams in `env`.
///
/// Safety guarantees:
/// - Invalid, empty, or unknown IDs fail closed with [`exit_code::USAGE`] (`8`).
/// - `advice_only` findings are always refused with [`exit_code::USAGE`] (`8`).
/// - `RiskScore::High` findings are refused in live mode with
///   [`exit_code::USAGE`] (`8`) unless `options.allow_high_risk` is `true`.
///   In `--dry-run`, high-risk findings are previewed with
///   `requires_allow_high_risk: true` without executing anything.
/// - Refusal is all-or-nothing: if any requested ID fails validation, no repair
///   in the batch starts and no restore point is requested.
/// - Live repairs run through [`DiagnosticEngine::run_repairs`] (deterministic
///   6-phase pipeline, VSS restore-point gate, audit logging).
/// - `--verify` re-scans only affected module(s) for settled repairs and never
///   touches `last_scan.json` or `last_scan_snapshot.json`.
pub async fn run_targeted_fix_with(options: &CliFixOptions, env: &CliFixEnv) -> CliFixOutcome {
    let requested_ids = match parse_fix_ids(&options.raw_fix_ids) {
        Ok(ids) => ids,
        Err(err) => {
            let report = CliFixReport {
                mode: CliFixMode::Refused,
                requested_ids: Vec::new(),
                dry_run: options.dry_run,
                verify_requested: options.verify,
                verified_modules: Vec::new(),
                vss: VssStatus::default(),
                plan: Vec::new(),
                results: Vec::new(),
                refusals: vec![RefusalEntry {
                    issue_id: String::new(),
                    code: RefusalCode::InvalidFixId,
                    reason: err.to_string(),
                    risk_score: None,
                    advice_only: None,
                }],
                failed_modules: Vec::new(),
                redacted: options.redact,
                exit_code: exit_code::USAGE,
            };
            return finalize_outcome(report, options, &env.identity);
        }
    };

    if env.cancel.is_cancelled() {
        return refused_cancelled(requested_ids, options, &env.identity);
    }

    // 1. Discover current findings (live scan unless caller explicitly injected issues).
    let (discovered_issues, mut failed_modules, scan_cancelled) = match env.initial_issues {
        Some(ref issues) => (issues.clone(), Vec::new(), false),
        None => scan_specific_modules(&env.engine, env.engine.modules(), &env.cancel).await,
    };
    if scan_cancelled {
        return refused_cancelled(requested_ids, options, &env.identity);
    }

    // 2. Preflight validation: fail closed before requesting VSS or running any repair.
    let (mut selected_issues, refusals) =
        preflight_select(&requested_ids, &discovered_issues, options);
    if !refusals.is_empty() {
        let report = CliFixReport {
            mode: CliFixMode::Refused,
            requested_ids,
            dry_run: options.dry_run,
            verify_requested: options.verify,
            verified_modules: Vec::new(),
            vss: VssStatus::default(),
            plan: Vec::new(),
            results: Vec::new(),
            refusals,
            failed_modules,
            redacted: options.redact,
            exit_code: exit_code::USAGE,
        };
        return finalize_outcome(report, options, &env.identity);
    }

    // Sort deterministically to match `DiagnosticEngine::run_repairs`.
    sort_by_repair_phase(&mut selected_issues);
    for issue in &mut selected_issues {
        issue.is_selected = true;
    }

    // 3. Dry-run preview (also runs engine simulation so DRYRUN audit entry matches CLI).
    if options.dry_run {
        let plan: Vec<DryRunPlanItem> = selected_issues
            .iter()
            .map(|issue| build_dry_run_item(issue, env.config.auto_backup_registry))
            .collect();

        let (fix_tx, mut fix_rx) = channel::<RepairEvent>(100);
        let sim_opts = RepairOptions {
            create_vss: false,
            dry_run: true,
            verbose_logging: env.config.verbose_logging,
        };
        let drain = tokio::spawn(async move { while fix_rx.recv().await.is_some() {} });
        let _ = env
            .engine
            .run_repairs(&mut selected_issues, sim_opts, fix_tx, env.cancel.clone())
            .await;
        let _ = drain.await;

        let report = CliFixReport {
            mode: CliFixMode::DryRun,
            requested_ids,
            dry_run: true,
            verify_requested: options.verify,
            verified_modules: Vec::new(),
            vss: VssStatus::default(),
            plan,
            results: Vec::new(),
            refusals: Vec::new(),
            failed_modules,
            redacted: options.redact,
            exit_code: exit_code::OK,
        };
        return finalize_outcome(report, options, &env.identity);
    }

    // 4. Live repair pass through WinMedic's 6-phase engine pipeline.
    let create_vss = !options.no_vss && env.config.create_vss_before_repair;
    let repair_opts = RepairOptions {
        create_vss,
        dry_run: false,
        verbose_logging: env.config.verbose_logging,
    };

    let (fix_tx, mut fix_rx) = channel::<RepairEvent>(100);
    let collector = tokio::spawn(async move {
        let mut tracker = RepairRunTracker::default();
        while let Some(evt) = fix_rx.recv().await {
            tracker.record(evt);
        }
        tracker
    });

    let _ = env
        .engine
        .run_repairs(
            &mut selected_issues,
            repair_opts,
            fix_tx,
            env.cancel.clone(),
        )
        .await;
    let tracker = collector.await.unwrap_or_default();

    if env.restart_stopped_services {
        tokio::join!(
            crate::utils::service::started_again(crate::utils::service::START_AGAIN_LIMIT),
            crate::modules::system_integrity::pending_dismounts(Duration::from_secs(60)),
        );
    }

    let mut results = build_fix_results(&selected_issues, &tracker);
    let vss = VssStatus {
        requested: tracker.vss_requested,
        success: tracker.vss_success,
        missing_aborted: tracker.restore_point_missing,
        message: tracker.vss_message,
    };

    // 5. Optional targeted post-repair verification (`--verify`), re-scanning only
    // affected module(s) for settled, non-reboot-pending fixes.
    let mut verified_modules = Vec::new();
    let mut verify_failed_modules = HashSet::new();
    let mut verify_cancelled = false;

    if options.verify && !tracker.cancelled && !vss.missing_aborted {
        let affected_module_ids = collect_verify_module_ids(&results);
        if !affected_module_ids.is_empty() {
            let (selected_mods, missing_mods) =
                resolve_modules_for_verify(&env.engine, &affected_module_ids);
            for missing in missing_mods {
                verify_failed_modules.insert(missing.clone());
                failed_modules.push(ModuleFailure {
                    module_id: missing,
                    error: "Module not registered on engine for --verify.".to_string(),
                });
            }
            verified_modules = selected_mods.iter().map(|m| m.id().to_string()).collect();

            if !selected_mods.is_empty() {
                let (rescan_issues, rescan_failures, cancelled) =
                    scan_specific_modules(&env.engine, &selected_mods, &env.cancel).await;
                verify_cancelled = cancelled;
                for fail in rescan_failures {
                    verify_failed_modules.insert(fail.module_id.clone());
                    failed_modules.push(fail);
                }
                if !verify_cancelled {
                    apply_verification_results(
                        &mut results,
                        &rescan_issues,
                        &verified_modules,
                        &verify_failed_modules,
                    );
                }
            }
        }
    }

    let code = compute_fix_exit_code(
        &results,
        &vss,
        tracker.cancelled || verify_cancelled,
        !verify_failed_modules.is_empty(),
    );

    let report = CliFixReport {
        mode: CliFixMode::Repair,
        requested_ids,
        dry_run: false,
        verify_requested: options.verify,
        verified_modules,
        vss,
        plan: Vec::new(),
        results,
        refusals: Vec::new(),
        failed_modules,
        redacted: options.redact,
        exit_code: code,
    };
    finalize_outcome(report, options, &env.identity)
}

fn refused_cancelled(
    requested_ids: Vec<String>,
    options: &CliFixOptions,
    identity: &Identity,
) -> CliFixOutcome {
    let report = CliFixReport {
        mode: CliFixMode::Refused,
        requested_ids,
        dry_run: options.dry_run,
        verify_requested: options.verify,
        verified_modules: Vec::new(),
        vss: VssStatus::default(),
        plan: Vec::new(),
        results: Vec::new(),
        refusals: vec![RefusalEntry {
            issue_id: String::new(),
            code: RefusalCode::Cancelled,
            reason: "Run cancelled before targeted repairs started.".to_string(),
            risk_score: None,
            advice_only: None,
        }],
        failed_modules: Vec::new(),
        redacted: options.redact,
        exit_code: exit_code::CANCELLED,
    };
    finalize_outcome(report, options, identity)
}

fn preflight_select(
    requested_ids: &[String],
    discovered_issues: &[Issue],
    options: &CliFixOptions,
) -> (Vec<Issue>, Vec<RefusalEntry>) {
    let mut selected = Vec::new();
    let mut refusals = Vec::new();

    for req_id in requested_ids {
        let Some(issue) = discovered_issues
            .iter()
            .find(|candidate| candidate.id.eq_ignore_ascii_case(req_id))
        else {
            refusals.push(RefusalEntry {
                issue_id: req_id.clone(),
                code: RefusalCode::UnknownIssue,
                reason: "Issue ID was not found in the current scan results.".to_string(),
                risk_score: None,
                advice_only: None,
            });
            continue;
        };

        if issue.advice_only {
            refusals.push(RefusalEntry {
                issue_id: issue.id.clone(),
                code: RefusalCode::AdviceOnly,
                reason: "Finding is advice-only and has no automated repair.".to_string(),
                risk_score: Some(issue.risk_score),
                advice_only: Some(true),
            });
            continue;
        }

        if issue.is_fixed {
            refusals.push(RefusalEntry {
                issue_id: issue.id.clone(),
                code: RefusalCode::AlreadyFixed,
                reason: "Finding is already marked fixed.".to_string(),
                risk_score: Some(issue.risk_score),
                advice_only: Some(false),
            });
            continue;
        }

        if issue.is_reboot_pending {
            refusals.push(RefusalEntry {
                issue_id: issue.id.clone(),
                code: RefusalCode::RebootPending,
                reason: "Finding was already repaired and is waiting for a Windows restart."
                    .to_string(),
                risk_score: Some(issue.risk_score),
                advice_only: Some(false),
            });
            continue;
        }

        if !options.dry_run && issue.risk_score == RiskScore::High && !options.allow_high_risk {
            refusals.push(RefusalEntry {
                issue_id: issue.id.clone(),
                code: RefusalCode::HighRiskRequiresApproval,
                reason:
                    "High-risk repair requires explicit user confirmation via --allow-high-risk."
                        .to_string(),
                risk_score: Some(RiskScore::High),
                advice_only: Some(false),
            });
            continue;
        }

        selected.push(issue.clone());
    }

    (selected, refusals)
}

fn sort_by_repair_phase(issues: &mut [Issue]) {
    issues.sort_by_key(|issue| {
        (
            issue.effective_repair_phase(),
            RepairPhase::intra_phase_rank(issue),
        )
    });
}

fn build_dry_run_item(issue: &Issue, auto_backup_registry: bool) -> DryRunPlanItem {
    let phase = issue.effective_repair_phase();
    let registry_keys = extract_registry_keys(issue);
    let backup_targets = extract_backup_targets(issue, &registry_keys, auto_backup_registry);

    DryRunPlanItem {
        issue_id: issue.id.clone(),
        module_id: issue.module_id.clone(),
        title: issue.title.clone(),
        risk_score: issue.risk_score,
        repair_phase: phase,
        repair_phase_label: phase.label().to_string(),
        requires_reboot: issue.requires_reboot,
        requires_allow_high_risk: issue.risk_score == RiskScore::High,
        deletes_files: issue.deletes_files,
        recommended_fix: issue.recommended_fix.clone(),
        fix_steps: issue.fix_steps.clone(),
        registry_keys,
        backup_targets,
    }
}

fn extract_registry_keys(issue: &Issue) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();

    let sources = issue
        .fix_steps
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(issue.recommended_fix.as_str()))
        .chain(std::iter::once(issue.technical_details.as_str()));

    for source in sources {
        for line in source.lines() {
            for key in find_registry_keys_in_line(line) {
                if seen.insert(key.to_ascii_lowercase()) {
                    keys.push(key);
                }
            }
        }
    }
    keys
}

fn find_registry_keys_in_line(line: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let mut matched: Option<usize> = None;
        for prefix in REGISTRY_HIVE_PREFIXES {
            let p_bytes = prefix.as_bytes();
            let prev_ok =
                pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_');
            if prev_ok
                && pos + p_bytes.len() <= bytes.len()
                && bytes[pos..pos + p_bytes.len()].eq_ignore_ascii_case(p_bytes)
            {
                matched = Some(pos + p_bytes.len());
                break;
            }
        }

        let Some(after_prefix) = matched else {
            pos = next_char_boundary(line, pos);
            continue;
        };

        let tail = &line[after_prefix..];
        let end_rel = registry_key_end(tail);
        let raw_key = &line[pos..after_prefix + end_rel];
        let cleaned = raw_key.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '.' | ',' | ';' | ')' | ']' | '\\' | '"' | '\'')
        });

        if cleaned.len() > (after_prefix - pos) {
            found.push(cleaned.to_string());
        }
        pos = (after_prefix + end_rel).max(next_char_boundary(line, pos));
    }

    found
}

fn registry_key_end(tail: &str) -> usize {
    for (i, &ch) in tail.as_bytes().iter().enumerate() {
        if matches!(
            ch,
            b';' | b',' | b')' | b']' | b'"' | b'\'' | b'=' | b'\t' | b'\r' | b'\n'
        ) {
            return i;
        }
        // Stop before command-line flags like ` /v`, ` /t`, ` /d`, ` /f` or
        // prose connectors introduced by ` before ` / ` and `.
        if ch == b' ' {
            let rest = &tail[i..];
            if rest.starts_with(" /")
                || rest.starts_with(" =")
                || rest.starts_with(" (")
                || rest.starts_with(" -")
                || starts_with_ignore_ascii_case(rest, " before ")
                || starts_with_ignore_ascii_case(rest, " and ")
                || starts_with_ignore_ascii_case(rest, " to ")
                || starts_with_ignore_ascii_case(rest, " into ")
            {
                return i;
            }
        }
    }
    tail.len()
}

fn extract_backup_targets(
    issue: &Issue,
    registry_keys: &[String],
    auto_backup_registry: bool,
) -> Vec<String> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let mut push_unique = |target: String| {
        let trimmed = target.trim().trim_end_matches(['.', ',', ';', ')']);
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            targets.push(trimmed.to_string());
        }
    };

    for step in &issue.fix_steps {
        let trimmed = step.trim();
        let rest = strip_prefix_ignore_ascii_case(trimmed, "Back up registry key ")
            .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "Backup registry key "))
            .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "Back up "))
            .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "Backup "));
        if let Some(target_raw) = rest {
            let cut = target_raw
                .find(" before ")
                .or_else(|| target_raw.find(" and "))
                .or_else(|| target_raw.find(" to "))
                .unwrap_or(target_raw.len());
            push_unique(target_raw[..cut].to_string());
        }
    }

    if auto_backup_registry {
        for key in registry_keys {
            push_unique(key.clone());
        }
    }

    targets
}

fn next_char_boundary(text: &str, idx: usize) -> usize {
    text[idx..]
        .chars()
        .next()
        .map_or(text.len(), |ch| idx + ch.len_utf8())
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    starts_with_ignore_ascii_case(text, prefix).then(|| &text[prefix.len()..])
}

async fn scan_specific_modules(
    engine: &Arc<DiagnosticEngine>,
    modules: &[Arc<dyn DiagnosticModule>],
    cancel: &CancellationToken,
) -> (Vec<Issue>, Vec<ModuleFailure>, bool) {
    let (tx, mut rx) = channel::<ScanEvent>(100);
    let collector = tokio::spawn(async move {
        let mut failed = Vec::new();
        let mut cancelled = false;
        while let Some(evt) = rx.recv().await {
            match evt {
                ScanEvent::ModuleFailed { module_id, error } => {
                    failed.push(ModuleFailure { module_id, error });
                }
                ScanEvent::ScanCancelled { .. } => cancelled = true,
                _ => {}
            }
        }
        (failed, cancelled)
    });

    let issues = engine.run_scan_modules(modules, tx, cancel.clone()).await;
    let (failed, cancelled) = collector.await.unwrap_or_default();
    (issues, failed, cancelled)
}

#[derive(Default)]
struct RepairRunTracker {
    vss_requested: bool,
    vss_success: Option<bool>,
    restore_point_missing: bool,
    vss_message: Option<String>,
    cancelled: bool,
    started_order: Vec<String>,
    finished: HashMap<String, Result<Repaired, String>>,
    cancelled_ids: HashSet<String>,
}

impl RepairRunTracker {
    fn record(&mut self, event: RepairEvent) {
        match event {
            RepairEvent::VssStarted => {
                self.vss_requested = true;
            }
            RepairEvent::VssCompleted { success, message } => {
                self.vss_success = Some(success);
                self.vss_message = Some(message);
            }
            RepairEvent::RestorePointMissing { message } => {
                self.restore_point_missing = true;
                self.vss_success = Some(false);
                self.vss_message = Some(message);
            }
            RepairEvent::FixStarted { issue_id, .. } => {
                self.started_order.push(issue_id);
            }
            RepairEvent::FixFinished { issue_id, result } => {
                self.finished.insert(issue_id, result);
            }
            RepairEvent::FixCancelled { issue_id } => {
                self.cancelled_ids.insert(issue_id);
                self.cancelled = true;
            }
            RepairEvent::RepairsCancelled { .. } => {
                self.cancelled = true;
            }
            RepairEvent::DryRunStarted { .. }
            | RepairEvent::FixStep { .. }
            | RepairEvent::FixOutput { .. }
            | RepairEvent::AllRepairsCompleted { .. } => {}
        }
    }
}

fn build_fix_results(selected_issues: &[Issue], tracker: &RepairRunTracker) -> Vec<FixIssueResult> {
    let by_id: HashMap<&str, &Issue> = selected_issues
        .iter()
        .map(|issue| (issue.id.as_str(), issue))
        .collect();

    let mut ordered_ids: Vec<&str> = Vec::with_capacity(selected_issues.len());
    let mut seen: HashSet<&str> = HashSet::new();

    for started_id in &tracker.started_order {
        if let Some((key, _)) = by_id.get_key_value(started_id.as_str())
            && seen.insert(*key)
        {
            ordered_ids.push(*key);
        }
    }
    for issue in selected_issues {
        if seen.insert(issue.id.as_str()) {
            ordered_ids.push(issue.id.as_str());
        }
    }

    ordered_ids
        .into_iter()
        .map(|id| {
            let issue = by_id[id];
            let (repair_status, message, reboot_required) =
                if let Some(result) = tracker.finished.get(id) {
                    match result {
                        Ok(Repaired::NothingToRemove(why)) => {
                            (RepairStatus::NothingToRemove, why.clone(), false)
                        }
                        Ok(Repaired::Changed(msg)) if issue.requires_reboot => {
                            (RepairStatus::RebootPending, msg.clone(), true)
                        }
                        Ok(Repaired::Changed(msg)) => (RepairStatus::Fixed, msg.clone(), false),
                        Err(err) => (RepairStatus::Failed, err.clone(), false),
                    }
                } else if tracker.cancelled_ids.contains(id) {
                    (
                        RepairStatus::Cancelled,
                        issue
                            .fix_error
                            .clone()
                            .unwrap_or_else(|| "Repair cancelled by the user.".to_string()),
                        false,
                    )
                } else if tracker.restore_point_missing {
                    (
                        RepairStatus::SkippedVssMissing,
                        issue.fix_error.clone().unwrap_or_else(|| {
                            "Repair was not started because no VSS restore point was created."
                                .to_string()
                        }),
                        false,
                    )
                } else if tracker.cancelled {
                    (
                        RepairStatus::Cancelled,
                        "Repair was not started because the run was cancelled.".to_string(),
                        false,
                    )
                } else {
                    (
                        RepairStatus::Failed,
                        issue.fix_error.clone().unwrap_or_else(|| {
                            "Repair did not report a completion event.".to_string()
                        }),
                        false,
                    )
                };

            FixIssueResult {
                issue_id: issue.id.clone(),
                module_id: issue.module_id.clone(),
                title: issue.title.clone(),
                risk_score: issue.risk_score,
                repair_phase: issue.effective_repair_phase(),
                repair_status,
                message,
                reboot_required,
                verified_resolved: None,
            }
        })
        .collect()
}

fn collect_verify_module_ids(results: &[FixIssueResult]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut module_ids = Vec::new();
    for res in results {
        if matches!(
            res.repair_status,
            RepairStatus::Fixed | RepairStatus::NothingToRemove
        ) && seen.insert(res.module_id.to_ascii_lowercase())
        {
            module_ids.push(res.module_id.clone());
        }
    }
    module_ids
}

fn resolve_modules_for_verify(
    engine: &DiagnosticEngine,
    requested_module_ids: &[String],
) -> (Vec<Arc<dyn DiagnosticModule>>, Vec<String>) {
    if let Ok(mods) = engine.filter_modules(&ModuleFilter::Only(requested_module_ids.to_vec())) {
        return (mods, Vec::new());
    }
    let selected: Vec<Arc<dyn DiagnosticModule>> = engine
        .modules()
        .iter()
        .filter(|m| {
            requested_module_ids
                .iter()
                .any(|id| m.id().eq_ignore_ascii_case(id))
        })
        .cloned()
        .collect();
    let missing: Vec<String> = requested_module_ids
        .iter()
        .filter(|id| !selected.iter().any(|m| m.id().eq_ignore_ascii_case(id)))
        .cloned()
        .collect();
    (selected, missing)
}

fn apply_verification_results(
    results: &mut [FixIssueResult],
    rescan_issues: &[Issue],
    verified_modules: &[String],
    verify_failed_modules: &HashSet<String>,
) {
    for res in results {
        if !matches!(
            res.repair_status,
            RepairStatus::Fixed | RepairStatus::NothingToRemove
        ) {
            continue;
        }
        let was_scanned = verified_modules
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&res.module_id));
        let failed = verify_failed_modules
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&res.module_id));
        if !was_scanned || failed {
            res.verified_resolved = None;
            continue;
        }
        let still_open = rescan_issues
            .iter()
            .any(|found| found.id.eq_ignore_ascii_case(&res.issue_id) && !found.is_fixed);
        res.verified_resolved = Some(!still_open);
    }
}

fn compute_fix_exit_code(
    results: &[FixIssueResult],
    vss: &VssStatus,
    cancelled: bool,
    verify_incomplete: bool,
) -> u8 {
    if cancelled {
        exit_code::CANCELLED
    } else if vss.missing_aborted
        || results.iter().any(|r| {
            matches!(
                r.repair_status,
                RepairStatus::Failed | RepairStatus::SkippedVssMissing
            ) || r.verified_resolved == Some(false)
        })
    {
        exit_code::FIX_FAILED
    } else if verify_incomplete {
        exit_code::INCOMPLETE
    } else {
        exit_code::OK
    }
}

fn finalize_outcome(
    report: CliFixReport,
    options: &CliFixOptions,
    identity: &Identity,
) -> CliFixOutcome {
    let report = if options.redact {
        redact_report(report, identity)
    } else {
        report
    };

    let output = if options.json {
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
    } else {
        let rendered = render_text_report(&report);
        if options.redact {
            identity.scrub_for_sharing(&rendered)
        } else {
            rendered
        }
    };

    CliFixOutcome {
        exit_code: report.exit_code,
        report,
        output,
    }
}

fn redact_report(report: CliFixReport, identity: &Identity) -> CliFixReport {
    let Ok(mut value) = serde_json::to_value(&report) else {
        return report;
    };
    redact_json_value(&mut value, identity);
    serde_json::from_value(value).unwrap_or(report)
}

fn redact_json_value(value: &mut serde_json::Value, identity: &Identity) {
    match value {
        serde_json::Value::String(s) => {
            *s = identity.scrub_for_sharing(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, identity);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                // Keep machine-readable enum tags untouched even if a user's
                // account name happens to collide with an enum variant string.
                if matches!(
                    key.as_str(),
                    "mode" | "code" | "repair_status" | "risk_score" | "repair_phase"
                ) {
                    continue;
                }
                redact_json_value(val, identity);
            }
        }
        _ => {}
    }
}

fn render_text_report(report: &CliFixReport) -> String {
    let mut out = String::new();
    let mode_label = match report.mode {
        CliFixMode::DryRun => "DRY RUN",
        CliFixMode::Repair => "REPAIR",
        CliFixMode::Refused => "REFUSED",
    };
    let _ = writeln!(out, "Mode: {mode_label}");
    if !report.requested_ids.is_empty() {
        let _ = writeln!(out, "Requested IDs: {}", report.requested_ids.join(", "));
    }

    for refusal in &report.refusals {
        let id = if refusal.issue_id.is_empty() {
            "<batch>"
        } else {
            refusal.issue_id.as_str()
        };
        let _ = writeln!(
            out,
            "[REFUSED] {id} ({:?}): {}",
            refusal.code, refusal.reason
        );
    }

    if report.vss.requested || report.vss.missing_aborted {
        let _ = writeln!(
            out,
            "[VSS] requested={} success={:?} aborted={} {}",
            report.vss.requested,
            report.vss.success,
            report.vss.missing_aborted,
            report.vss.message.as_deref().unwrap_or("")
        );
    }

    for item in &report.plan {
        let _ = writeln!(
            out,
            "[PLAN] {} | module={} | risk={:?} | phase={} | reboot={} | allow_high_risk_required={}",
            item.issue_id,
            item.module_id,
            item.risk_score,
            item.repair_phase_label,
            item.requires_reboot,
            item.requires_allow_high_risk
        );
        let _ = writeln!(out, "  Title: {}", item.title);
        if !item.recommended_fix.is_empty() {
            let _ = writeln!(out, "  Recommended: {}", item.recommended_fix);
        }
        for (idx, step) in item.fix_steps.iter().enumerate() {
            let _ = writeln!(out, "  Step {}: {}", idx + 1, step);
        }
        if !item.registry_keys.is_empty() {
            let _ = writeln!(out, "  Registry keys: {}", item.registry_keys.join(", "));
        }
        if !item.backup_targets.is_empty() {
            let _ = writeln!(out, "  Backup targets: {}", item.backup_targets.join(", "));
        }
    }

    for res in &report.results {
        let verified = match res.verified_resolved {
            Some(true) => "true",
            Some(false) => "false",
            None => "none",
        };
        let _ = writeln!(
            out,
            "[{:?}] {} | reboot_required={} | verified_resolved={} | {}",
            res.repair_status, res.issue_id, res.reboot_required, verified, res.message
        );
    }

    if report.verify_requested && !report.verified_modules.is_empty() {
        let _ = writeln!(
            out,
            "Verified modules: {}",
            report.verified_modules.join(", ")
        );
    }

    for failure in &report.failed_modules {
        let _ = writeln!(
            out,
            "[MODULE FAILED] {}: {}",
            failure.module_id, failure.error
        );
    }

    let _ = writeln!(
        out,
        "Exit code {}: {}",
        report.exit_code,
        exit_code::describe(report.exit_code)
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::Severity;
    use crate::modules::{FixProgress, ModuleProgress};
    use crate::safety::audit::AuditLogger;
    use crate::safety::reg_backup::RegBackupManager;
    use crate::safety::restore_point::RestorePointService;
    use crate::utils::cmd::{CmdOutput, CommandRunner, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc::Sender;

    type FixHandler = Arc<dyn Fn(&str) -> Result<Repaired, String> + Send + Sync>;

    /// Configurable fake module keeping all tests strictly off the live OS.
    struct FakeModule {
        id: &'static str,
        scan_batches: Mutex<Vec<Vec<Issue>>>,
        scan_count: AtomicUsize,
        fix_calls: Arc<Mutex<Vec<String>>>,
        fix_handler: Option<FixHandler>,
        runner: Option<Arc<dyn CommandRunner>>,
        backup_dir: Option<std::path::PathBuf>,
    }

    impl FakeModule {
        fn new(id: &'static str, initial_issues: Vec<Issue>) -> Self {
            Self {
                id,
                scan_batches: Mutex::new(vec![initial_issues]),
                scan_count: AtomicUsize::new(0),
                fix_calls: Arc::new(Mutex::new(Vec::new())),
                fix_handler: None,
                runner: None,
                backup_dir: None,
            }
        }

        fn with_rescan(self, rescan_issues: Vec<Issue>) -> Self {
            self.scan_batches.lock().unwrap().push(rescan_issues);
            self
        }

        fn with_shared_log(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
            self.fix_calls = log;
            self
        }

        fn with_fix_handler<F>(mut self, handler: F) -> Self
        where
            F: Fn(&str) -> Result<Repaired, String> + Send + Sync + 'static,
        {
            self.fix_handler = Some(Arc::new(handler));
            self
        }

        fn with_registry_backup(
            mut self,
            runner: Arc<dyn CommandRunner>,
            backup_dir: std::path::PathBuf,
        ) -> Self {
            self.runner = Some(runner);
            self.backup_dir = Some(backup_dir);
            self
        }

        fn scan_count(&self) -> usize {
            self.scan_count.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl DiagnosticModule for FakeModule {
        fn id(&self) -> &'static str {
            self.id
        }

        fn name(&self) -> &'static str {
            self.id
        }

        fn description(&self) -> &'static str {
            "Test module"
        }

        fn icon(&self) -> &'static str {
            "[T]"
        }

        async fn scan(
            &self,
            _progress_tx: Option<Sender<ModuleProgress>>,
        ) -> Result<Vec<Issue>, String> {
            let idx = self.scan_count.fetch_add(1, Ordering::SeqCst);
            let batches = self.scan_batches.lock().unwrap();
            let chosen = batches.get(idx).or_else(|| batches.last());
            Ok(chosen.cloned().unwrap_or_default())
        }

        async fn fix(
            &self,
            issue_id: &str,
            _progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<String, String> {
            self.fix_calls.lock().unwrap().push(issue_id.to_string());
            if let (Some(runner), Some(backup_dir)) = (&self.runner, &self.backup_dir) {
                RegBackupManager::with_dir(backup_dir.clone())
                    .export_key_with(
                        runner.as_ref(),
                        r"HKLM\SOFTWARE\Policies\WinMedicTest",
                        "Targeted test backup",
                    )
                    .await?;
            }
            Ok(format!("Fixed {issue_id}"))
        }

        async fn repair(
            &self,
            issue_id: &str,
            progress_tx: Option<Sender<FixProgress>>,
        ) -> Result<Repaired, String> {
            if let Some(ref handler) = self.fix_handler {
                self.fix_calls.lock().unwrap().push(issue_id.to_string());
                return handler(issue_id);
            }
            self.fix(issue_id, progress_tx).await.map(Repaired::Changed)
        }
    }

    fn make_issue(id: &str, module_id: &str, severity: Severity, risk: RiskScore) -> Issue {
        Issue::new(
            id,
            module_id,
            format!("Title {id}"),
            "Category",
            severity,
            risk,
            format!("Desc {id}"),
            format!("Details {id}"),
            format!("Fix {id}"),
            vec![format!("Step for {id}")],
        )
    }

    fn test_env(modules: Vec<Arc<dyn DiagnosticModule>>, rp: RestorePointService) -> CliFixEnv {
        CliFixEnv {
            config: AppConfig::default(),
            engine: Arc::new(DiagnosticEngine::with_modules(modules).with_restore_points(rp)),
            cancel: CancellationToken::new(),
            initial_issues: None,
            restart_stopped_services: false,
            identity: Identity::default(),
        }
    }

    #[tokio::test]
    async fn parse_fix_ids_deduplicates_and_rejects_invalid_inputs() {
        let ok_cases: &[(&[&str], &[&str])] = &[
            (&["net_dns_failure"], &["net_dns_failure"]),
            (
                &[
                    "net_dns_failure, clock_offset",
                    "NET_DNS_FAILURE",
                    "sys_sfc_corrupt",
                ],
                &["net_dns_failure", "clock_offset", "sys_sfc_corrupt"],
            ),
            (&["id-1.ok", "id_2"], &["id-1.ok", "id_2"]),
        ];
        for (input, expected) in ok_cases {
            let parsed = parse_fix_ids(input).expect("valid IDs should parse");
            assert_eq!(parsed, *expected, "input={input:?}");
        }

        let too_long = "a".repeat(MAX_FIX_ID_LEN + 1);
        let err_cases: Vec<Vec<&str>> = vec![
            vec![],
            vec![""],
            vec!["  ,  "],
            vec!["a,,b"],
            vec!["a,"],
            vec![",a"],
            vec!["bad id"],
            vec!["../escape"],
            vec![r"a\b"],
            vec!["a/b"],
            vec!["-flag"],
            vec!["a..b"],
            vec![".leading"],
            vec!["trailing."],
            vec!["a;b"],
            vec![too_long.as_str()],
        ];
        for input in err_cases {
            assert!(
                parse_fix_ids(&input).is_err(),
                "expected error for {input:?}"
            );
        }

        // End-to-end invalid ID returns USAGE (8) and structured RefusalCode::InvalidFixId.
        let env = test_env(Vec::new(), RestorePointService::inert());
        let outcome = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["bad id".to_string()],
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;
        assert_eq!(outcome.exit_code, exit_code::USAGE);
        assert_eq!(outcome.report.mode, CliFixMode::Refused);
        assert_eq!(outcome.report.refusals.len(), 1);
        assert_eq!(outcome.report.refusals[0].code, RefusalCode::InvalidFixId);
        let parsed: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
        assert_eq!(parsed["exit_code"], exit_code::USAGE);
        assert_eq!(parsed["refusals"][0]["code"], "invalid_fix_id");
    }

    #[tokio::test]
    async fn dry_run_previews_steps_risk_phase_backup_targets_and_reboot_without_mutating() {
        let temp = TempDir::new("cli_fix_dry_run");
        let audit = AuditLogger::with_dir_and_size(temp.join("logs"), 1024 * 1024);

        let mut high_issue = make_issue(
            "tweak_bcd_numproc",
            "tweaks",
            Severity::Critical,
            RiskScore::High,
        )
        .with_requires_reboot(true)
        .with_deletes_files(false);
        high_issue.fix_steps = vec![
            r"Back up registry key HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
                .to_string(),
            r"reg.exe add HKLM\SOFTWARE\Policies\Microsoft\Windows\System /v Test /t REG_DWORD /d 0 /f"
                .to_string(),
        ];
        let low_issue = make_issue(
            "clock_offset",
            "clock_restart",
            Severity::Warning,
            RiskScore::Low,
        );

        let calls = Arc::new(Mutex::new(Vec::new()));
        let tweaks =
            Arc::new(FakeModule::new("tweaks", vec![high_issue]).with_shared_log(calls.clone()));
        let clock = Arc::new(
            FakeModule::new("clock_restart", vec![low_issue]).with_shared_log(calls.clone()),
        );

        let env = CliFixEnv {
            config: AppConfig::default(),
            engine: Arc::new(
                DiagnosticEngine::with_modules(vec![tweaks, clock])
                    .with_restore_points(RestorePointService::declined())
                    .with_audit_log(audit.clone()),
            ),
            cancel: CancellationToken::new(),
            initial_issues: None,
            restart_stopped_services: false,
            identity: Identity::default(),
        };

        let outcome = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["tweak_bcd_numproc,clock_offset".to_string()],
                dry_run: true,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;

        assert_eq!(outcome.exit_code, exit_code::OK);
        assert_eq!(outcome.report.mode, CliFixMode::DryRun);
        assert!(!outcome.report.vss.requested);
        assert!(calls.lock().unwrap().is_empty());

        // Plan follows deterministic phase order: Phase 1 (clock_offset) before Phase 2 (tweak_bcd_numproc).
        assert_eq!(outcome.report.plan.len(), 2);
        assert_eq!(outcome.report.plan[0].issue_id, "clock_offset");
        assert_eq!(
            outcome.report.plan[0].repair_phase,
            RepairPhase::NetworkAndTime
        );
        assert!(!outcome.report.plan[0].requires_allow_high_risk);

        let bcd = &outcome.report.plan[1];
        assert_eq!(bcd.issue_id, "tweak_bcd_numproc");
        assert_eq!(bcd.risk_score, RiskScore::High);
        assert_eq!(bcd.repair_phase, RepairPhase::PoliciesAndServices);
        assert!(bcd.requires_reboot);
        assert!(bcd.requires_allow_high_risk);
        assert_eq!(
            bcd.registry_keys,
            vec![
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System",
            ]
        );
        assert_eq!(bcd.backup_targets, bcd.registry_keys);
        assert_eq!(bcd.fix_steps.len(), 2);

        let roundtrip: CliFixReport = serde_json::from_str(&outcome.output).unwrap();
        assert_eq!(roundtrip, outcome.report);

        let actions: Vec<String> = audit
            .get_history()
            .into_iter()
            .map(|e| e.action_type)
            .collect();
        assert!(actions.iter().all(|a| a == "DRYRUN" || a == "SCAN"));
        assert!(actions.iter().any(|a| a == "DRYRUN"));
    }

    #[tokio::test]
    async fn refuses_advice_only_unknown_and_settled_issues_fail_closed() {
        let safe = make_issue(
            "net_dns_failure",
            "network",
            Severity::Warning,
            RiskScore::Low,
        );
        let advice = make_issue(
            "whea_memory_error",
            "whea_logger",
            Severity::Critical,
            RiskScore::Low,
        )
        .with_advice_only();
        let mut already_fixed =
            make_issue("storage_temp", "storage", Severity::Warning, RiskScore::Low);
        already_fixed.is_fixed = true;
        let mut waiting = make_issue(
            "pagefile_fix",
            "page_file",
            Severity::Warning,
            RiskScore::Low,
        )
        .with_requires_reboot(true);
        waiting.is_reboot_pending = true;

        let calls = Arc::new(Mutex::new(Vec::new()));
        let network =
            Arc::new(FakeModule::new("network", vec![safe]).with_shared_log(calls.clone()));
        let whea =
            Arc::new(FakeModule::new("whea_logger", vec![advice]).with_shared_log(calls.clone()));
        let storage = Arc::new(
            FakeModule::new("storage", vec![already_fixed]).with_shared_log(calls.clone()),
        );
        let pagefile =
            Arc::new(FakeModule::new("page_file", vec![waiting]).with_shared_log(calls.clone()));

        let env = test_env(
            vec![network, whea, storage, pagefile],
            RestorePointService::declined(),
        );

        type RefusalExpectation<'a> = (Option<&'a str>, RefusalCode);
        type RefusalCase<'a> = (&'a str, bool, &'a [RefusalExpectation<'a>]);

        let cases: &[RefusalCase<'_>] = &[
            (
                "whea_memory_error",
                false,
                &[(Some("whea_memory_error"), RefusalCode::AdviceOnly)],
            ),
            (
                "whea_memory_error",
                true,
                &[(Some("whea_memory_error"), RefusalCode::AdviceOnly)],
            ),
            (
                "does_not_exist",
                false,
                &[(Some("does_not_exist"), RefusalCode::UnknownIssue)],
            ),
            (
                "net_dns_failure,whea_memory_error,does_not_exist,storage_temp,pagefile_fix",
                false,
                &[
                    (Some("whea_memory_error"), RefusalCode::AdviceOnly),
                    (Some("does_not_exist"), RefusalCode::UnknownIssue),
                    (Some("storage_temp"), RefusalCode::AlreadyFixed),
                    (Some("pagefile_fix"), RefusalCode::RebootPending),
                ],
            ),
        ];

        for (raw, dry_run, expected_refusals) in cases {
            let outcome = run_targeted_fix_with(
                &CliFixOptions {
                    raw_fix_ids: vec![(*raw).to_string()],
                    dry_run: *dry_run,
                    json: true,
                    ..CliFixOptions::default()
                },
                &env,
            )
            .await;

            assert_eq!(
                outcome.exit_code,
                exit_code::USAGE,
                "raw={raw} dry_run={dry_run}"
            );
            assert_eq!(outcome.report.mode, CliFixMode::Refused);
            assert!(outcome.report.results.is_empty());
            assert!(calls.lock().unwrap().is_empty());
            let actual: Vec<(Option<&str>, RefusalCode)> = outcome
                .report
                .refusals
                .iter()
                .map(|r| (Some(r.issue_id.as_str()), r.code))
                .collect();
            assert_eq!(actual, *expected_refusals, "raw={raw} dry_run={dry_run}");
        }
    }

    #[tokio::test]
    async fn high_risk_refused_without_flag_and_allowed_with_flag() {
        let safe = make_issue(
            "net_dns_failure",
            "network",
            Severity::Warning,
            RiskScore::Low,
        );
        let high = make_issue("tweak_risky", "tweaks", Severity::Critical, RiskScore::High);
        let calls = Arc::new(Mutex::new(Vec::new()));

        let env = test_env(
            vec![
                Arc::new(FakeModule::new("network", vec![safe]).with_shared_log(calls.clone())),
                Arc::new(FakeModule::new("tweaks", vec![high]).with_shared_log(calls.clone())),
            ],
            RestorePointService::created(),
        );

        // Mixed safe + high without --allow-high-risk fails closed: zero repairs run.
        let refused = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["net_dns_failure,tweak_risky".to_string()],
                allow_high_risk: false,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;
        assert_eq!(refused.exit_code, exit_code::USAGE);
        assert_eq!(refused.report.mode, CliFixMode::Refused);
        assert_eq!(refused.report.refusals.len(), 1);
        assert_eq!(refused.report.refusals[0].issue_id, "tweak_risky");
        assert_eq!(
            refused.report.refusals[0].code,
            RefusalCode::HighRiskRequiresApproval
        );
        assert_eq!(refused.report.refusals[0].risk_score, Some(RiskScore::High));
        assert!(calls.lock().unwrap().is_empty());

        // With --allow-high-risk, the high-risk repair runs cleanly.
        let allowed = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["tweak_risky".to_string()],
                allow_high_risk: true,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;
        assert_eq!(allowed.exit_code, exit_code::OK);
        assert_eq!(allowed.report.mode, CliFixMode::Repair);
        assert_eq!(allowed.report.results.len(), 1);
        assert_eq!(allowed.report.results[0].issue_id, "tweak_risky");
        assert_eq!(allowed.report.results[0].repair_status, RepairStatus::Fixed);
        assert_eq!(*calls.lock().unwrap(), vec!["tweak_risky"]);
    }

    #[tokio::test]
    async fn vss_gate_aborts_before_repair_unless_no_vss_is_set() {
        let temp = TempDir::new("cli_fix_vss_gate");
        let audit = AuditLogger::with_dir_and_size(temp.join("logs"), 1024 * 1024);
        let backup_dir = temp.join("backups");
        let mock_runner = Arc::new(MockCommandRunner::new());
        mock_runner.add_response(
            "reg.exe export",
            CmdOutput::ok("The operation completed successfully."),
        );
        mock_runner.add_written_file(
            "reg.exe export",
            2,
            b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\WinMedicTest]\r\n\"Flag\"=dword:00000001\r\n".to_vec(),
        );

        let calls = Arc::new(Mutex::new(Vec::new()));
        let issue = make_issue(
            "tweak_policy_test",
            "tweaks",
            Severity::Warning,
            RiskScore::Low,
        );
        let module = Arc::new(
            FakeModule::new("tweaks", vec![issue])
                .with_shared_log(calls.clone())
                .with_registry_backup(mock_runner.clone(), backup_dir.clone()),
        );

        let env = CliFixEnv {
            config: AppConfig::default(),
            engine: Arc::new(
                DiagnosticEngine::with_modules(vec![module])
                    .with_restore_points(RestorePointService::declined())
                    .with_audit_log(audit.clone()),
            ),
            cancel: CancellationToken::new(),
            initial_issues: None,
            restart_stopped_services: false,
            identity: Identity::default(),
        };

        // Without --no-vss, declined VSS aborts before repair and writes zero backups.
        let blocked = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["tweak_policy_test".to_string()],
                no_vss: false,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;
        assert_eq!(blocked.exit_code, exit_code::FIX_FAILED);
        assert!(blocked.report.vss.requested);
        assert_eq!(blocked.report.vss.success, Some(false));
        assert!(blocked.report.vss.missing_aborted);
        assert_eq!(
            blocked.report.results[0].repair_status,
            RepairStatus::SkippedVssMissing
        );
        assert!(calls.lock().unwrap().is_empty());
        assert!(mock_runner.executed().is_empty());
        assert!(
            audit
                .get_history()
                .iter()
                .any(|e| e.action_type == "BACKUP" && e.status == "WARNING")
        );

        // With --no-vss, repair runs, writes an anchored backup through MockCommandRunner, and succeeds.
        let bypassed = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["tweak_policy_test".to_string()],
                no_vss: true,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;
        assert_eq!(bypassed.exit_code, exit_code::OK);
        assert!(!bypassed.report.vss.requested);
        assert!(!bypassed.report.vss.missing_aborted);
        assert_eq!(
            bypassed.report.results[0].repair_status,
            RepairStatus::Fixed
        );
        assert_eq!(*calls.lock().unwrap(), vec!["tweak_policy_test"]);
        assert_eq!(
            RegBackupManager::with_dir(backup_dir).list_backups().len(),
            1
        );
    }

    #[tokio::test]
    async fn executes_targeted_repairs_in_deterministic_phase_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let issues = [
            make_issue(
                "storage_dirty_bit",
                "storage",
                Severity::Warning,
                RiskScore::Low,
            )
            .with_requires_reboot(true),
            make_issue(
                "sys_sfc_corrupt",
                "system_integrity",
                Severity::Critical,
                RiskScore::Low,
            ),
            make_issue(
                "sys_dism_corrupt",
                "system_integrity",
                Severity::Critical,
                RiskScore::Low,
            ),
            make_issue(
                "storage_temp_bloat",
                "storage",
                Severity::Warning,
                RiskScore::Low,
            ),
            make_issue(
                "tweak_policy_x",
                "tweaks",
                Severity::Warning,
                RiskScore::Low,
            ),
            make_issue(
                "clock_offset",
                "clock_restart",
                Severity::Warning,
                RiskScore::Low,
            ),
            make_issue(
                "net_dns_failure",
                "network",
                Severity::Warning,
                RiskScore::Low,
            ),
            make_issue(
                "tweak_svc_dhcp",
                "tweaks",
                Severity::Warning,
                RiskScore::Low,
            ),
        ];

        let mut modules: Vec<Arc<dyn DiagnosticModule>> = Vec::new();
        for mod_id in [
            "storage",
            "system_integrity",
            "tweaks",
            "clock_restart",
            "network",
        ] {
            let owned: Vec<Issue> = issues
                .iter()
                .filter(|i| i.module_id == mod_id)
                .cloned()
                .collect();
            modules.push(Arc::new(
                FakeModule::new(mod_id, owned).with_shared_log(log.clone()),
            ));
        }

        let env = test_env(modules, RestorePointService::created());
        let outcome = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec![
                    "storage_dirty_bit".to_string(),
                    "sys_sfc_corrupt".to_string(),
                    "sys_dism_corrupt".to_string(),
                    "storage_temp_bloat".to_string(),
                    "tweak_policy_x".to_string(),
                    "clock_offset".to_string(),
                    "net_dns_failure".to_string(),
                    "tweak_svc_dhcp".to_string(),
                ],
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;

        let expected = vec![
            "tweak_svc_dhcp",     // Phase 1, rank 0
            "net_dns_failure",    // Phase 1, rank 1
            "clock_offset",       // Phase 1, rank 2
            "tweak_policy_x",     // Phase 2
            "storage_temp_bloat", // Phase 3
            "sys_dism_corrupt",   // Phase 4
            "sys_sfc_corrupt",    // Phase 5
            "storage_dirty_bit",  // Phase 6 (reboot-requiring)
        ];

        assert_eq!(outcome.exit_code, exit_code::OK);
        assert_eq!(*log.lock().unwrap(), expected);
        let reported_order: Vec<&str> = outcome
            .report
            .results
            .iter()
            .map(|r| r.issue_id.as_str())
            .collect();
        assert_eq!(reported_order, expected);
        assert!(outcome.report.results.last().unwrap().reboot_required);
        assert_eq!(
            outcome.report.results.last().unwrap().repair_status,
            RepairStatus::RebootPending
        );
    }

    #[tokio::test]
    async fn verify_rescans_only_affected_modules_and_preserves_snapshots() {
        let temp = TempDir::new("cli_fix_verify");
        let snapshot_path = temp.write_file(
            crate::engine::scan_diff::SCAN_SNAPSHOT_FILE_NAME,
            br#"{"format":1,"timestamp":"2026-12-01 00:00:00","health_score":50,"issues":[]}"#,
        );
        let state_path = temp.write_file(
            crate::app::scan_state::SCAN_STATE_FILE_NAME,
            br#"{"format":1,"timestamp":"2026-12-01 00:00:00","health_score":50,"issues":[],"module_statuses":[]}"#,
        );
        let snapshot_before = std::fs::read(&snapshot_path).unwrap();
        let state_before = std::fs::read(&state_path).unwrap();

        let net_issue = make_issue(
            "net_dns_failure",
            "network",
            Severity::Warning,
            RiskScore::Low,
        );
        let tweak_issue = make_issue(
            "tweak_persists",
            "tweaks",
            Severity::Warning,
            RiskScore::Low,
        );
        let reboot_issue = make_issue(
            "pagefile_reboot",
            "page_file",
            Severity::Warning,
            RiskScore::Low,
        )
        .with_requires_reboot(true);
        let unrelated_issue = make_issue("storage_info", "storage", Severity::Info, RiskScore::Low);

        // `network` resolves on rescan; `tweaks` persists on rescan; `page_file` needs reboot;
        // `storage` is unrelated and must never be re-scanned during --verify.
        let network = Arc::new(FakeModule::new("network", vec![net_issue]).with_rescan(Vec::new()));
        let tweaks = Arc::new(
            FakeModule::new("tweaks", vec![tweak_issue.clone()]).with_rescan(vec![tweak_issue]),
        );
        let pagefile = Arc::new(FakeModule::new("page_file", vec![reboot_issue]));
        let storage = Arc::new(FakeModule::new("storage", vec![unrelated_issue]));

        let env = test_env(
            vec![
                network.clone(),
                tweaks.clone(),
                pagefile.clone(),
                storage.clone(),
            ],
            RestorePointService::created(),
        );

        let outcome = run_targeted_fix_with(
            &CliFixOptions {
                raw_fix_ids: vec!["net_dns_failure,tweak_persists,pagefile_reboot".to_string()],
                verify: true,
                json: true,
                ..CliFixOptions::default()
            },
            &env,
        )
        .await;

        assert_eq!(network.scan_count(), 2);
        assert_eq!(tweaks.scan_count(), 2);
        assert_eq!(pagefile.scan_count(), 1);
        assert_eq!(storage.scan_count(), 1);
        assert_eq!(outcome.report.verified_modules, vec!["network", "tweaks"]);
        assert_eq!(outcome.exit_code, exit_code::FIX_FAILED);

        let by_id: HashMap<&str, &FixIssueResult> = outcome
            .report
            .results
            .iter()
            .map(|r| (r.issue_id.as_str(), r))
            .collect();
        assert_eq!(by_id["net_dns_failure"].verified_resolved, Some(true));
        assert_eq!(by_id["tweak_persists"].verified_resolved, Some(false));
        assert_eq!(
            by_id["pagefile_reboot"].repair_status,
            RepairStatus::RebootPending
        );
        assert!(by_id["pagefile_reboot"].reboot_required);
        assert_eq!(by_id["pagefile_reboot"].verified_resolved, None);

        // Full-scan snapshot and GUI state files must remain byte-for-byte untouched.
        assert_eq!(std::fs::read(&snapshot_path).unwrap(), snapshot_before);
        assert_eq!(std::fs::read(&state_path).unwrap(), state_before);

        // JSON exposes the exact verification contract fields.
        let json: serde_json::Value = serde_json::from_str(&outcome.output).unwrap();
        let net_entry = json["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["issue_id"] == "net_dns_failure")
            .unwrap();
        assert_eq!(net_entry["repair_status"], "fixed");
        assert_eq!(net_entry["reboot_required"], false);
        assert_eq!(net_entry["verified_resolved"], true);
    }

    #[tokio::test]
    async fn redact_scrubs_sensitive_identity_in_json_and_text_outputs() {
        let mut issue = make_issue(
            "net_dns_failure",
            "network",
            Severity::Warning,
            RiskScore::Low,
        );
        issue.title = r"Profile C:\Users\AliceDev on WORKSTATION-99 (CORPDIR\AliceDev)".to_string();
        issue.fix_steps =
            vec![r"Inspect C:\Users\AliceDev\AppData and D:\Users\BobOther\log.txt".to_string()];
        issue.recommended_fix =
            "Check https://example.com/hook?token=supersecret on WORKSTATION-99".to_string();

        let module = Arc::new(
            FakeModule::new("network", vec![issue]).with_fix_handler(|_| {
                Ok(Repaired::Changed(
                    r"Repaired C:\Users\AliceDev and D:\Users\BobOther\log.txt via https://example.com/hook?token=supersecret for SID S-1-5-21-123456789-987654321-111222333-1001 on WORKSTATION-99"
                        .to_string(),
                ))
            }),
        );

        let identity = Identity {
            profile: r"C:\Users\AliceDev".to_string(),
            user: "AliceDev".to_string(),
            computer: "WORKSTATION-99".to_string(),
            domain: "CORPDIR".to_string(),
        };

        let env = CliFixEnv {
            config: AppConfig::default(),
            engine: Arc::new(
                DiagnosticEngine::with_modules(vec![module])
                    .with_restore_points(RestorePointService::created()),
            ),
            cancel: CancellationToken::new(),
            initial_issues: None,
            restart_stopped_services: false,
            identity,
        };

        for (dry_run, as_json) in [(false, true), (false, false), (true, true), (true, false)] {
            let outcome = run_targeted_fix_with(
                &CliFixOptions {
                    raw_fix_ids: vec!["net_dns_failure".to_string()],
                    dry_run,
                    json: as_json,
                    redact: true,
                    ..CliFixOptions::default()
                },
                &env,
            )
            .await;

            assert_eq!(outcome.exit_code, exit_code::OK);
            assert!(outcome.report.redacted);
            if dry_run {
                assert_eq!(outcome.report.plan[0].issue_id, "net_dns_failure");
                assert_eq!(outcome.report.plan[0].risk_score, RiskScore::Low);
                assert_eq!(
                    outcome.report.plan[0].repair_phase,
                    RepairPhase::NetworkAndTime
                );
            } else {
                assert_eq!(outcome.report.results[0].issue_id, "net_dns_failure");
                assert_eq!(outcome.report.results[0].repair_status, RepairStatus::Fixed);
                assert_eq!(outcome.report.results[0].risk_score, RiskScore::Low);
                assert_eq!(
                    outcome.report.results[0].repair_phase,
                    RepairPhase::NetworkAndTime
                );
            }

            let lowered = outcome.output.to_ascii_lowercase();
            for secret in [
                "alicedev",
                "workstation-99",
                "corpdir",
                "bobother",
                "supersecret",
            ] {
                assert!(
                    !lowered.contains(secret),
                    "sensitive token '{secret}' leaked (dry_run={dry_run}, json={as_json}):\n{}",
                    outcome.output
                );
            }
            if !dry_run {
                assert!(
                    !lowered.contains("s-1-5-21-"),
                    "SID leaked (json={as_json}):\n{}",
                    outcome.output
                );
            }
        }
    }
}
