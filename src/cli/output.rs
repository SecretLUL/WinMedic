//! Shared CLI output options, unified outcome emission, and enum-safe redaction.
//!
//! Every CLI module (`cli`, `cli_inspect`, `cli_fix`, `cli_safety`) routes
//! `--json` / `--redact` rendering and stdout/stderr emission through this
//! module so:
//! - privacy redaction is implemented once and never corrupts machine-readable
//!   JSON enum variants, status tags, error codes, or SHA-256 digests even when
//!   a username, computer name, or AD domain collides with an enum token;
//! - stdout/stderr routing and exit-code handling follow one uniform contract
//!   across every headless command (`--json` always emits its structured
//!   document on stdout; human-readable text routes errors to stderr).

use crate::engine::exit_code;
use crate::utils::crash_report::Identity;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::io::Write;

/// Output formatting options shared across every headless CLI command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputOptions {
    /// Emit structured JSON instead of human-readable text (`--json`).
    pub json: bool,
    /// Scrub usernames, computer names, domains, user profile paths, SIDs, and
    /// URL query secrets (`--redact`).
    pub redact: bool,
}

/// Unified stdout/stderr/exit-code outcome returned by CLI command handlers.
///
/// In `--json` mode, structured documents (including structured error payloads)
/// are always placed in `stdout` so scripts piping stdout into a JSON parser
/// always receive valid JSON. In text mode, normal output goes to `stdout` and
/// error messages go to `stderr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutcome {
    pub exit_code: u8,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl CliOutcome {
    pub fn stdout(exit_code: u8, text: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: Some(text.into()),
            stderr: None,
        }
    }

    pub fn stderr(exit_code: u8, text: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: None,
            stderr: Some(text.into()),
        }
    }

    pub fn both(exit_code: u8, stdout: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: Some(stdout.into()),
            stderr: Some(stderr.into()),
        }
    }

    /// Whether this outcome ended with a non-zero exit code.
    pub fn is_error(&self) -> bool {
        self.exit_code != exit_code::OK
    }

    /// Emit non-empty `stdout` / `stderr` content to the process streams and
    /// return `exit_code`.
    pub fn emit(&self) -> u8 {
        if let Some(ref text) = self.stdout
            && !text.is_empty()
        {
            println!("{text}");
        }
        if let Some(ref text) = self.stderr
            && !text.is_empty()
        {
            eprintln!("{text}");
        }
        self.exit_code
    }

    /// Emit non-empty `stdout` / `stderr` content to explicit writers (used by
    /// unit tests to assert stream routing without touching real stdio) and
    /// return `exit_code`.
    pub fn emit_to(&self, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
        if let Some(ref text) = self.stdout
            && !text.is_empty()
        {
            let _ = writeln!(stdout, "{text}");
        }
        if let Some(ref text) = self.stderr
            && !text.is_empty()
        {
            let _ = writeln!(stderr, "{text}");
        }
        self.exit_code
    }
}

/// JSON object keys whose direct *string* values are machine-readable enum
/// variants, protocol status/error codes, or cryptographic hashes and must not
/// be rewritten by privacy redaction even when a username, hostname, or domain
/// happens to match the token (e.g. a user named `Info`, `Low`, `Critical`,
/// `Passed`, `Repair`, or `Verified`).
///
/// When a protected key maps to a JSON object (such as serde's externally
/// tagged `ModuleStatus::Failed("C:\\Users\\Alice\\err")`), the object key is
/// already preserved and recursion still scrubs the free-text string value
/// inside the object.
const PROTECTED_JSON_STRING_KEYS: &[&str] = &[
    // Core finding enums (`engine::issue`)
    "severity",
    "risk_score",
    "benefit",
    "pace",
    "repair_phase",
    // Targeted repair enums (`cli_fix`)
    "mode",
    "code",
    "repair_status",
    // Inspection, audit, and safety status/enum/error tags
    "status",
    "action",
    "action_type",
    "kind",
    "integrity_status",
    "error_code",
    // SHA-256 digests (`cli_safety` / `reg_backup`)
    "expected_sha256",
    "actual_sha256",
];

/// Scrub sensitive identity tokens (user profile paths, other `<Drive>:\Users\`
/// paths, computer name, AD domain, username, SIDs, and URL query secrets) from
/// plain text using [`Identity::scrub_for_sharing`].
pub fn redact_text(text: &str, identity: &Identity) -> String {
    identity.scrub_for_sharing(text)
}

/// Conditionally scrub `text` when `redact` is `true`, borrowing without
/// allocation when `redact` is `false`.
pub fn redact_str<'a>(text: &'a str, redact: bool, identity: &Identity) -> Cow<'a, str> {
    if redact {
        Cow::Owned(redact_text(text, identity))
    } else {
        Cow::Borrowed(text)
    }
}

/// Recursively scrub free-text JSON string values using [`redact_text`].
///
/// Object keys, non-string primitives (booleans, numbers, null), and direct
/// string values under `PROTECTED_JSON_STRING_KEYS` are preserved untouched
/// so schema field names, enum variants, status/error codes, and SHA-256
/// digests can never be corrupted if a username or hostname matches them.
pub fn redact_json_value(value: &mut serde_json::Value, identity: &Identity) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_text(s, identity);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, identity);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if PROTECTED_JSON_STRING_KEYS.contains(&key.as_str())
                    && matches!(val, serde_json::Value::String(_))
                {
                    continue;
                }
                redact_json_value(val, identity);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Redact a serialized JSON string using enum-safe [`redact_json_value`].
pub fn redact_json_str(json: &str, identity: &Identity) -> String {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(mut value) => {
            redact_json_value(&mut value, identity);
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| redact_text(json, identity))
        }
        Err(_) => redact_text(json, identity),
    }
}

/// Serialize `value` to pretty JSON, applying enum-safe redaction when
/// `redact` is `true`.
pub fn render_json<T: Serialize>(
    value: &T,
    redact: bool,
    identity: &Identity,
) -> Result<String, String> {
    let mut json = serde_json::to_value(value).map_err(|e| e.to_string())?;
    if redact {
        redact_json_value(&mut json, identity);
    }
    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())
}

/// Failure returned when JSON round-trip redaction cannot serialize or
/// deserialize a typed value.
///
/// Callers must treat this error as fail-closed and never emit unredacted data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactionError {
    Serialize(String),
    Deserialize(String),
}

impl std::fmt::Display for RedactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize(err) => write!(f, "redaction serialization failed: {err}"),
            Self::Deserialize(err) => write!(f, "redaction deserialization failed: {err}"),
        }
    }
}

impl std::error::Error for RedactionError {}

/// Serialize `value` to a [`serde_json::Value`], scrub free-text strings with
/// enum-safe [`redact_json_value`], and deserialize back into `D`.
///
/// Fails closed with [`RedactionError`] if serialization or deserialization
/// fails so unredacted values are never returned on error.
pub fn redact_value_into<S: Serialize + ?Sized, D: DeserializeOwned>(
    value: &S,
    identity: &Identity,
) -> Result<D, RedactionError> {
    let mut json =
        serde_json::to_value(value).map_err(|e| RedactionError::Serialize(e.to_string()))?;
    redact_json_value(&mut json, identity);
    serde_json::from_value(json).map_err(|e| RedactionError::Deserialize(e.to_string()))
}

/// Redact a typed value by round-tripping through `serde_json::Value` with
/// enum-safe [`redact_json_value`].
///
/// Fails closed with [`RedactionError`] rather than returning an unredacted
/// clone if serialization or deserialization fails.
pub fn redact_via_json<T: Serialize + DeserializeOwned>(
    value: &T,
    identity: &Identity,
) -> Result<T, RedactionError> {
    redact_value_into(value, identity)
}

/// Redact a slice of typed values by round-tripping through
/// `serde_json::Value` with enum-safe [`redact_json_value`].
///
/// Fails closed with [`RedactionError`] rather than returning unredacted items
/// if serialization or deserialization fails.
pub fn redact_slice_via_json<T: Serialize + DeserializeOwned>(
    items: &[T],
    identity: &Identity,
) -> Result<Vec<T>, RedactionError> {
    redact_value_into(items, identity)
}

/// Render a structured report as either pretty JSON (always on `stdout`) or
/// human-readable text (on `stderr` when `text_is_error`, otherwise `stdout`),
/// applying enum-safe redaction when `options.redact` is `true`.
pub fn render_report_outcome<T: Serialize>(
    code: u8,
    report: &T,
    options: OutputOptions,
    identity: &Identity,
    text_is_error: bool,
    render_text: impl FnOnce(&T) -> String,
) -> Result<CliOutcome, String> {
    if options.json {
        let json = render_json(report, options.redact, identity)?;
        return Ok(CliOutcome::stdout(code, json));
    }
    let rendered = render_text(report);
    let text = redact_str(&rendered, options.redact, identity).into_owned();
    Ok(if text_is_error {
        CliOutcome::stderr(code, text)
    } else {
        CliOutcome::stdout(code, text)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_fix::{
        CliFixMode, CliFixReport, FixIssueResult, RefusalCode, RefusalEntry, RepairStatus,
        VssStatus,
    };
    use crate::cli_inspect::{
        InspectError, ModuleStatusEntry, ShowIssueReport, StatusCounts, StatusIssueSummary,
        StatusReport,
    };
    use crate::cli_safety::{
        ArchiveAction, ArchiveReport, BackupInspection, BackupIntegrityStatus, BackupListReport,
        RollbackReport,
    };
    use crate::engine::issue::{
        Issue, RepairBenefit, RepairPace, RepairPhase, RiskScore, Severity,
    };
    use crate::modules::ModuleStatus;
    use crate::safety::audit::AuditEntry;

    #[test]
    fn enum_safe_redaction_preserves_enums_while_scrubbing_colliding_identities() {
        // Table of identity collisions spanning every CLI module's enum tokens.
        let cases: &[(&str, &str, &str)] = &[
            ("severity_risk", "Critical", "Low"),
            ("info_medium", "Info", "Medium"),
            ("warning_high", "Warning", "High"),
            ("module_passed", "Passed", "OPEN"),
            ("repair_enums", "repair", "fixed"),
            ("refusal_phase", "advice_only", "NetworkAndTime"),
            ("benefit_pace", "Internet", "Quick"),
            ("safety_enums", "verified", "archive"),
            ("error_status", "scan_state_missing", "SUCCESS"),
        ];

        for &(case, user, computer) in cases {
            let identity = Identity {
                profile: format!(r"C:\Users\{user}"),
                user: user.to_string(),
                computer: computer.to_string(),
                domain: "CORP".to_string(),
            };

            // 1. Issue + scan JSON (`cli`)
            let issue = Issue::new(
                "net_dns_failure",
                "network",
                format!(r"Failure for {user} on {computer} at C:\Users\{user}\net.log"),
                "Network",
                Severity::Critical,
                RiskScore::Low,
                format!("Host {computer} description for {user}"),
                format!(r"Details C:\Users\{user}\trace.log"),
                format!("Fix on {computer}"),
                vec![format!(r"Step for {user} on {computer}")],
            )
            .with_benefit(RepairBenefit::Internet)
            .with_pace(RepairPace::Quick)
            .with_repair_phase(RepairPhase::NetworkAndTime);

            let redacted_issue = redact_via_json(&issue, &identity)
                .unwrap_or_else(|e| panic!("{case}: redact_via_json failed: {e}"));
            assert_eq!(redacted_issue.severity, Severity::Critical, "{case}");
            assert_eq!(redacted_issue.risk_score, RiskScore::Low, "{case}");
            assert_eq!(
                redacted_issue.benefit,
                Some(RepairBenefit::Internet),
                "{case}"
            );
            assert_eq!(redacted_issue.pace, Some(RepairPace::Quick), "{case}");
            assert_eq!(
                redacted_issue.repair_phase,
                Some(RepairPhase::NetworkAndTime),
                "{case}"
            );
            assert!(!redacted_issue.title.contains(user), "{case}");
            assert!(!redacted_issue.title.contains(computer), "{case}");
            assert!(!redacted_issue.technical_details.contains(user), "{case}");

            // 2. `cli_inspect`: StatusReport (including `ModuleStatus::Passed` AND
            //    `ModuleStatus::Failed(free_text)`), ShowIssueReport, InspectError, AuditEntry.
            let status_report = StatusReport {
                timestamp: "2026-12-23 12:00:00".to_string(),
                health_score: 70,
                scan_duration_secs: Some(5),
                reboot_pending: false,
                reboot_reason: Some(format!("Pending for {user} on {computer}")),
                pending_restart_issue_ids: Vec::new(),
                counts: StatusCounts {
                    total: 1,
                    open: 1,
                    open_critical: 0,
                    open_warning: 1,
                    open_info: 0,
                    advice_only: 0,
                    fixed: 0,
                    reboot_pending: 0,
                    failed: 0,
                    archived: 0,
                },
                issues: vec![StatusIssueSummary {
                    id: "net_dns_failure".to_string(),
                    module: "network".to_string(),
                    title: format!("Issue for {user} on {computer}"),
                    severity: Severity::Warning,
                    risk_score: RiskScore::High,
                    status: "OPEN".to_string(),
                    advice_only: false,
                    requires_reboot: false,
                    is_reboot_pending: false,
                    is_fixed: false,
                    fix_error: Some(format!(r"Denied at C:\Users\{user}\err.log")),
                }],
                module_statuses: vec![
                    ModuleStatusEntry {
                        id: "network".to_string(),
                        name: "Network".to_string(),
                        icon: "[N]".to_string(),
                        status: ModuleStatus::Passed,
                    },
                    ModuleStatusEntry {
                        id: "storage".to_string(),
                        name: "Storage".to_string(),
                        icon: "[S]".to_string(),
                        status: ModuleStatus::Failed(format!(
                            r"Failed reading C:\Users\{user}\disk.log on {computer}"
                        )),
                    },
                ],
                not_checked: Vec::new(),
                scan_diff: None,
            };
            let status_json = render_json(&status_report, true, &identity).unwrap();
            let parsed_status: StatusReport =
                serde_json::from_str(&status_json).unwrap_or_else(|e| {
                    panic!("{case}: status JSON must stay valid: {e}\n{status_json}")
                });
            assert_eq!(
                parsed_status.issues[0].severity,
                Severity::Warning,
                "{case}"
            );
            assert_eq!(
                parsed_status.issues[0].risk_score,
                RiskScore::High,
                "{case}"
            );
            assert_eq!(parsed_status.issues[0].status, "OPEN", "{case}");
            assert_eq!(
                parsed_status.module_statuses[0].status,
                ModuleStatus::Passed,
                "{case}"
            );
            match &parsed_status.module_statuses[1].status {
                ModuleStatus::Failed(msg) => {
                    assert!(
                        !msg.contains(user),
                        "{case}: ModuleStatus::Failed leaked user: {msg}"
                    );
                    assert!(
                        !msg.contains(computer),
                        "{case}: ModuleStatus::Failed leaked computer: {msg}"
                    );
                }
                other => panic!("{case}: expected Failed variant, got {other:?}"),
            }
            assert!(!parsed_status.issues[0].title.contains(user), "{case}");
            assert!(
                !parsed_status
                    .reboot_reason
                    .as_deref()
                    .unwrap()
                    .contains(computer),
                "{case}"
            );

            let show_report = ShowIssueReport {
                scan_timestamp: "2026-12-23 12:00:00".to_string(),
                id: "net_dns_failure".to_string(),
                module: "network".to_string(),
                title: format!("Title {user} on {computer}"),
                category: "Network".to_string(),
                severity: Severity::Info,
                risk_score: RiskScore::Medium,
                repair_phase: RepairPhase::NetworkAndTime,
                repair_phase_label: RepairPhase::NetworkAndTime.label().to_string(),
                status: "OPEN".to_string(),
                description: format!("Desc for {user}"),
                technical_details: format!(r"C:\Users\{user}\file.log"),
                recommended_fix: format!("Fix on {computer}"),
                fix_steps: Vec::new(),
                default_selected: true,
                is_fixed: false,
                requires_reboot: false,
                is_reboot_pending: false,
                advice_only: false,
                is_repairable: true,
                archived: false,
                fix_error: None,
                nothing_to_remove: None,
                reclaimable_bytes: None,
                benefit: Some(RepairBenefit::Internet),
                pace: Some(RepairPace::Quick),
                frees_unmeasured: false,
                deletes_files: false,
                deselect_on_failure: false,
                timestamp: "2026-12-23 12:00:00".to_string(),
            };
            let show_json = render_json(&show_report, true, &identity).unwrap();
            let parsed_show: ShowIssueReport = serde_json::from_str(&show_json)
                .unwrap_or_else(|e| panic!("{case}: show JSON must stay valid: {e}\n{show_json}"));
            assert_eq!(parsed_show.severity, Severity::Info, "{case}");
            assert_eq!(parsed_show.risk_score, RiskScore::Medium, "{case}");
            assert_eq!(
                parsed_show.repair_phase,
                RepairPhase::NetworkAndTime,
                "{case}"
            );
            assert_eq!(parsed_show.benefit, Some(RepairBenefit::Internet), "{case}");
            assert_eq!(parsed_show.pace, Some(RepairPace::Quick), "{case}");
            assert!(!parsed_show.technical_details.contains(user), "{case}");

            let inspect_err = InspectError {
                error_code: "scan_state_missing".to_string(),
                error: format!(r"Missing at C:\Users\{user}\last_scan.json on {computer}"),
                issue_id: None,
            };
            let err_json = render_json(&inspect_err, true, &identity).unwrap();
            let parsed_err: InspectError = serde_json::from_str(&err_json).unwrap();
            assert_eq!(parsed_err.error_code, "scan_state_missing", "{case}");
            assert!(!parsed_err.error.contains(user), "{case}");
            assert!(!parsed_err.error.contains(computer), "{case}");

            let audit = AuditEntry {
                timestamp: "2026-12-23 12:00:00".to_string(),
                action_type: "FIX".to_string(),
                module_id: "network".to_string(),
                title: format!("Fixed {user} on {computer}"),
                status: "SUCCESS".to_string(),
                details: format!(r"C:\Users\{user}\run.log"),
                duration_ms: Some(12),
            };
            let audit_json = render_json(&audit, true, &identity).unwrap();
            let parsed_audit: AuditEntry = serde_json::from_str(&audit_json).unwrap();
            assert_eq!(parsed_audit.action_type, "FIX", "{case}");
            assert_eq!(parsed_audit.status, "SUCCESS", "{case}");
            assert!(!parsed_audit.details.contains(user), "{case}");

            // 3. `cli_fix`: CliFixReport
            let fix_report = CliFixReport {
                mode: CliFixMode::Repair,
                requested_ids: vec!["net_dns_failure".to_string()],
                dry_run: false,
                verify_requested: false,
                verified_modules: Vec::new(),
                vss: VssStatus::default(),
                plan: Vec::new(),
                results: vec![FixIssueResult {
                    issue_id: "net_dns_failure".to_string(),
                    module_id: "network".to_string(),
                    title: format!("Fix {user} on {computer}"),
                    risk_score: RiskScore::Low,
                    repair_phase: RepairPhase::NetworkAndTime,
                    repair_status: RepairStatus::Fixed,
                    message: format!(r"Cleaned C:\Users\{user}\cache on {computer}"),
                    reboot_required: false,
                    verified_resolved: Some(true),
                }],
                refusals: vec![RefusalEntry {
                    issue_id: "hw_advice".to_string(),
                    code: RefusalCode::AdviceOnly,
                    reason: format!("Advice for {user} on {computer}"),
                    risk_score: Some(RiskScore::High),
                    advice_only: Some(true),
                }],
                failed_modules: Vec::new(),
                redacted: true,
                exit_code: exit_code::OK,
            };
            let fix_json = render_json(&fix_report, true, &identity).unwrap();
            let parsed_fix: CliFixReport = serde_json::from_str(&fix_json)
                .unwrap_or_else(|e| panic!("{case}: fix JSON must stay valid: {e}\n{fix_json}"));
            assert_eq!(parsed_fix.mode, CliFixMode::Repair, "{case}");
            assert_eq!(
                parsed_fix.results[0].repair_status,
                RepairStatus::Fixed,
                "{case}"
            );
            assert_eq!(
                parsed_fix.refusals[0].code,
                RefusalCode::AdviceOnly,
                "{case}"
            );
            assert!(!parsed_fix.results[0].message.contains(user), "{case}");
            assert!(!parsed_fix.results[0].message.contains(computer), "{case}");

            // 4. `cli_safety`: BackupListReport, RollbackReport, ArchiveReport
            let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let backup_list = BackupListReport {
                status: "ok".to_string(),
                exit_code: exit_code::OK,
                backup_dir: format!(r"C:\Users\{user}\backups"),
                backups: vec![BackupInspection {
                    id: "reg_20261223_120000_power.reg".to_string(),
                    timestamp: "2026-12-23 12:00:00".to_string(),
                    description: format!("Backup by {user} on {computer}"),
                    key_path: r"HKLM\SYSTEM\CurrentControlSet\Control\Power".to_string(),
                    file_path: format!(r"C:\Users\{user}\backups\reg_20261223_120000_power.reg"),
                    kind: crate::safety::reg_backup::BackupKind::Registry,
                    expected_sha256: sha.to_string(),
                    actual_sha256: Some(sha.to_string()),
                    integrity_status: BackupIntegrityStatus::Verified,
                    error: None,
                }],
                backups_error: None,
                restore_points_queried: false,
                restore_points: Vec::new(),
                restore_points_error: None,
            };
            let backups_json = render_json(&backup_list, true, &identity).unwrap();
            let parsed_backups: BackupListReport = serde_json::from_str(&backups_json)
                .unwrap_or_else(|e| panic!("{case}: backups JSON invalid: {e}\n{backups_json}"));
            assert_eq!(parsed_backups.status, "ok", "{case}");
            assert_eq!(
                parsed_backups.backups[0].integrity_status,
                BackupIntegrityStatus::Verified,
                "{case}"
            );
            assert_eq!(parsed_backups.backups[0].expected_sha256, sha, "{case}");
            assert!(!parsed_backups.backup_dir.contains(user), "{case}");
            assert!(
                !parsed_backups.backups[0].description.contains(computer),
                "{case}"
            );

            let rollback = RollbackReport {
                status: "ok".to_string(),
                exit_code: exit_code::OK,
                dry_run: true,
                backup_id: "reg_20261223_120000_power.reg".to_string(),
                would_import: true,
                imported: false,
                timestamp: Some("2026-12-23 12:00:00".to_string()),
                description: Some(format!("Rollback on {computer} by {user}")),
                key_path: None,
                file_path: Some(format!(r"C:\Users\{user}\b.reg")),
                expected_sha256: Some(sha.to_string()),
                actual_sha256: Some(sha.to_string()),
                integrity_status: Some(BackupIntegrityStatus::Verified),
                error_code: None,
                message: Some(format!("Ready on {computer}")),
            };
            let rb_json = render_json(&rollback, true, &identity).unwrap();
            let parsed_rb: RollbackReport = serde_json::from_str(&rb_json).unwrap();
            assert_eq!(
                parsed_rb.integrity_status,
                Some(BackupIntegrityStatus::Verified),
                "{case}"
            );
            assert!(
                !parsed_rb.file_path.as_deref().unwrap().contains(user),
                "{case}"
            );

            let archive = ArchiveReport {
                status: "ok".to_string(),
                exit_code: exit_code::OK,
                action: ArchiveAction::Archive,
                issue_id: "net_dns_failure".to_string(),
                changed: true,
                archived_count: 1,
                entry: None,
                error_code: None,
                message: Some(format!("Archived for {user} on {computer}")),
            };
            let arch_json = render_json(&archive, true, &identity).unwrap();
            let parsed_arch: ArchiveReport = serde_json::from_str(&arch_json).unwrap();
            assert_eq!(parsed_arch.action, ArchiveAction::Archive, "{case}");
            assert_eq!(parsed_arch.status, "ok", "{case}");
            assert!(
                !parsed_arch.message.as_deref().unwrap().contains(user),
                "{case}"
            );
        }
    }

    #[test]
    fn cli_outcome_emit_to_routes_stdout_stderr_and_exit_codes_uniformly() {
        let cases = [
            (
                "stdout_only",
                CliOutcome::stdout(exit_code::OK, "ok payload"),
                exit_code::OK,
                "ok payload\n",
                "",
                false,
            ),
            (
                "stderr_only",
                CliOutcome::stderr(exit_code::USAGE, "usage error"),
                exit_code::USAGE,
                "",
                "usage error\n",
                true,
            ),
            (
                "both_streams",
                CliOutcome::both(exit_code::INTERNAL_ERROR, "summary", "detail error"),
                exit_code::INTERNAL_ERROR,
                "summary\n",
                "detail error\n",
                true,
            ),
            (
                "no_streams",
                CliOutcome {
                    exit_code: exit_code::OK,
                    stdout: None,
                    stderr: None,
                },
                exit_code::OK,
                "",
                "",
                false,
            ),
            (
                "empty_strings_suppressed",
                CliOutcome::both(exit_code::WARNINGS, "", ""),
                exit_code::WARNINGS,
                "",
                "",
                true,
            ),
        ];

        for (case, outcome, expected_code, expected_out, expected_err, expected_is_err) in cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = outcome.emit_to(&mut out, &mut err);
            assert_eq!(code, expected_code, "{case}");
            assert_eq!(outcome.is_error(), expected_is_err, "{case}");
            assert_eq!(String::from_utf8(out).unwrap(), expected_out, "{case}");
            assert_eq!(String::from_utf8(err).unwrap(), expected_err, "{case}");
        }
    }

    #[test]
    fn redact_via_json_fails_closed_on_serialize_and_deserialize_errors() {
        use serde::{Deserialize, Serialize};

        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum UnprotectedTag {
            AlphaVariant,
        }

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct UnprotectedReport {
            unprotected_tag: UnprotectedTag,
            secret: String,
        }

        let colliding = Identity {
            profile: r"C:\Users\alpha_variant".to_string(),
            user: "alpha_variant".to_string(),
            computer: "SECRET-HOST".to_string(),
            domain: "SECRET-DOM".to_string(),
        };
        let report = UnprotectedReport {
            unprotected_tag: UnprotectedTag::AlphaVariant,
            secret: r"C:\Users\alpha_variant on SECRET-HOST".to_string(),
        };

        assert!(matches!(
            redact_via_json(&report, &colliding),
            Err(RedactionError::Deserialize(_))
        ));
        assert!(matches!(
            redact_slice_via_json(std::slice::from_ref(&report), &colliding),
            Err(RedactionError::Deserialize(_))
        ));

        struct FailingSerialize;
        impl Serialize for FailingSerialize {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("intentional serialization error"))
            }
        }
        impl<'de> Deserialize<'de> for FailingSerialize {
            fn deserialize<D: serde::Deserializer<'de>>(
                _deserializer: D,
            ) -> Result<Self, D::Error> {
                Ok(Self)
            }
        }

        assert!(matches!(
            redact_via_json(&FailingSerialize, &colliding),
            Err(RedactionError::Serialize(_))
        ));
        assert!(matches!(
            redact_slice_via_json(&[FailingSerialize], &colliding),
            Err(RedactionError::Serialize(_))
        ));
    }

    #[test]
    fn redaction_contract_zero_canary_leaks_across_all_cli_reports_and_formats() {
        use crate::cli::command::IssueIdError;
        use crate::cli_fix::{DryRunPlanItem, ModuleFailure};
        use crate::cli_inspect::{HistoryReport, ListModulesReport, ModuleInfo};
        use crate::cli_safety::RestorePointEntry;
        use crate::config::ArchivedFinding;
        use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
        use crate::engine::reporter::{DiagnosticReporter, REDACTED_HOSTNAME, ReportInput};
        use crate::engine::scan_diff::{ScanDiff, SnapshotIssue};
        use crate::modules::NotChecked;
        use crate::safety::reg_backup::BackupKind;

        const CANARY_HOST: &str = "CANARYHOST";
        const CANARY_USER: &str = "CANARYUSER";
        const CANARY_PATH: &str = "CANARYPATH";
        const CANARY_DOM: &str = "CANARYDOM";
        const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let identity = Identity {
            profile: format!(r"C:\Users\{CANARY_PATH}"),
            user: CANARY_USER.to_string(),
            computer: CANARY_HOST.to_string(),
            domain: CANARY_DOM.to_string(),
        };

        let canary = |field: &str| {
            format!(
                r"{field} {CANARY_HOST} {CANARY_DOM}\{CANARY_USER} C:\Users\{CANARY_PATH}\leak.log"
            )
        };

        let assert_no_canary_leaks = |surface: &str, text: &str| {
            let lower = text.to_lowercase();
            for token in [CANARY_HOST, CANARY_USER, CANARY_PATH, CANARY_DOM] {
                assert!(
                    !lower.contains(&token.to_lowercase()),
                    "{surface} leaked canary token '{token}':\n{text}"
                );
            }
        };

        // Sanity check: unredacted canary string contains every token.
        let sample_canary = canary("probe");
        for token in [CANARY_HOST, CANARY_USER, CANARY_PATH, CANARY_DOM] {
            assert!(sample_canary.contains(token), "missing {token}");
        }

        // 1. Scan reports (JSON, Markdown, HTML, AI prompt)
        let mut issue = Issue::new(
            canary("issue_id"),
            canary("module_id"),
            canary("title"),
            canary("category"),
            Severity::Critical,
            RiskScore::High,
            canary("description"),
            canary("technical_details"),
            canary("recommended_fix"),
            vec![canary("fix_step_1"), canary("fix_step_2")],
        )
        .with_benefit(RepairBenefit::Internet)
        .with_pace(RepairPace::Long)
        .with_repair_phase(RepairPhase::NetworkAndTime);
        issue.fix_error = Some(canary("fix_error"));
        issue.nothing_to_remove = Some(canary("nothing_to_remove"));
        issue.timestamp = canary("timestamp");

        let issues = vec![issue];
        let snap_issue = |tag: &str, sev: Severity| SnapshotIssue {
            id: canary(&format!("{tag}_id")),
            module_id: canary(&format!("{tag}_mod")),
            title: canary(&format!("{tag}_title")),
            severity: sev,
        };
        let scan_diff = ScanDiff {
            previous_timestamp: canary("prev_ts"),
            previous_health_score: 60,
            current_timestamp: canary("curr_ts"),
            current_health_score: 80,
            resolved: vec![snap_issue("resolved", Severity::Critical)],
            persisting: vec![snap_issue("persisting", Severity::Warning)],
            new: vec![snap_issue("new", Severity::Info)],
        };
        let audit_entries = vec![AuditEntry {
            timestamp: canary("audit_ts"),
            action_type: "FIX".to_string(),
            module_id: canary("audit_mod"),
            title: canary("audit_title"),
            status: "SUCCESS".to_string(),
            details: canary("audit_details"),
            duration_ms: Some(42),
        }];
        let not_checked = vec![canary("not_checked_note")];

        let raw_scan_json = DiagnosticReporter::render_json(&ReportInput {
            issues: &issues,
            health_score: 80,
            audit_entries: &audit_entries,
            archived: 1,
            not_checked: &not_checked,
            scan_diff: Some(&scan_diff),
            hostname: Some(REDACTED_HOSTNAME),
        });
        let redacted_scan_json = redact_json_str(&raw_scan_json, &identity);
        assert!(serde_json::from_str::<serde_json::Value>(&redacted_scan_json).is_ok());
        assert_no_canary_leaks("scan_json", &redacted_scan_json);

        let redacted_issues = redact_slice_via_json(&issues, &identity).unwrap();
        let redacted_audit = redact_slice_via_json(&audit_entries, &identity).unwrap();
        let redacted_diff = redact_via_json(&scan_diff, &identity).unwrap();
        let redacted_notes: Vec<String> = not_checked
            .iter()
            .map(|n| redact_text(n, &identity))
            .collect();
        let redacted_input = ReportInput {
            issues: &redacted_issues,
            health_score: 80,
            audit_entries: &redacted_audit,
            archived: 1,
            not_checked: &redacted_notes,
            scan_diff: Some(&redacted_diff),
            hostname: Some(REDACTED_HOSTNAME),
        };
        assert_no_canary_leaks(
            "scan_markdown",
            &DiagnosticReporter::render_markdown(&redacted_input),
        );
        assert_no_canary_leaks(
            "scan_html",
            &DiagnosticReporter::render_html(&redacted_input),
        );

        let ai_prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &issues,
                health_score: 80,
                scan_diff: Some(&scan_diff),
                not_checked: &not_checked,
                archived_count: 1,
            },
            &AiPromptContext {
                winmedic_version: "1.1.0".to_string(),
                windows_build: "Windows 11 Pro".to_string(),
                architecture: "x64".to_string(),
                identity: identity.clone(),
            },
        );
        assert_no_canary_leaks("scan_ai_prompt", &ai_prompt);

        // 2. Helper asserting zero leaks in render_json, redact_via_json, and text outcome.
        let check_report =
            |label: &str, json_str: String, roundtripped_json: String, text_outcome: CliOutcome| {
                assert_no_canary_leaks(&format!("{label}_render_json"), &json_str);
                assert_no_canary_leaks(&format!("{label}_redact_via_json"), &roundtripped_json);
                if let Some(ref out) = text_outcome.stdout {
                    assert_no_canary_leaks(&format!("{label}_text_stdout"), out);
                }
                if let Some(ref err) = text_outcome.stderr {
                    assert_no_canary_leaks(&format!("{label}_text_stderr"), err);
                }
            };

        let text_opts = OutputOptions {
            json: false,
            redact: true,
        };

        // 3. `cli_inspect` reports
        let status_report = StatusReport {
            timestamp: canary("status_ts"),
            health_score: 65,
            scan_duration_secs: Some(9),
            reboot_pending: true,
            reboot_reason: Some(canary("reboot_reason")),
            pending_restart_issue_ids: vec![canary("pending_id")],
            counts: StatusCounts {
                total: 1,
                open: 1,
                open_critical: 1,
                open_warning: 0,
                open_info: 0,
                advice_only: 0,
                fixed: 0,
                reboot_pending: 1,
                failed: 1,
                archived: 0,
            },
            issues: vec![StatusIssueSummary {
                id: canary("sum_id"),
                module: canary("sum_mod"),
                title: canary("sum_title"),
                severity: Severity::Critical,
                risk_score: RiskScore::Medium,
                status: "FAILED".to_string(),
                advice_only: false,
                requires_reboot: true,
                is_reboot_pending: true,
                is_fixed: false,
                fix_error: Some(canary("sum_fix_err")),
            }],
            module_statuses: vec![ModuleStatusEntry {
                id: canary("ms_id"),
                name: canary("ms_name"),
                icon: canary("ms_icon"),
                status: ModuleStatus::Failed(canary("ms_failed_msg")),
            }],
            not_checked: vec![NotChecked {
                module_id: canary("nc_mod"),
                note: canary("nc_note"),
            }],
            scan_diff: Some(scan_diff.clone()),
        };
        check_report(
            "StatusReport",
            render_json(&status_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&status_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &status_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let show_report = ShowIssueReport {
            scan_timestamp: canary("show_scan_ts"),
            id: canary("show_id"),
            module: canary("show_mod"),
            title: canary("show_title"),
            category: canary("show_cat"),
            severity: Severity::Warning,
            risk_score: RiskScore::Low,
            repair_phase: RepairPhase::StorageAndCleanup,
            repair_phase_label: canary("show_phase_label"),
            status: "OPEN".to_string(),
            description: canary("show_desc"),
            technical_details: canary("show_tech"),
            recommended_fix: canary("show_rec"),
            fix_steps: vec![canary("show_step")],
            default_selected: true,
            is_fixed: false,
            requires_reboot: false,
            is_reboot_pending: false,
            advice_only: false,
            is_repairable: true,
            archived: false,
            fix_error: Some(canary("show_err")),
            nothing_to_remove: Some(canary("show_ntr")),
            reclaimable_bytes: Some(1024),
            benefit: Some(RepairBenefit::Disk),
            pace: Some(RepairPace::Minutes),
            frees_unmeasured: false,
            deletes_files: true,
            deselect_on_failure: false,
            timestamp: canary("show_ts"),
        };
        check_report(
            "ShowIssueReport",
            render_json(&show_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&show_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &show_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let list_modules_report = ListModulesReport {
            count: 1,
            modules: vec![ModuleInfo {
                id: canary("mod_id"),
                name: canary("mod_name"),
                description: canary("mod_desc"),
            }],
        };
        check_report(
            "ListModulesReport",
            render_json(&list_modules_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(
                &redact_via_json(&list_modules_report, &identity).unwrap(),
            )
            .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &list_modules_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let history_report = HistoryReport {
            limit: 20,
            returned: 1,
            truncated: false,
            history_found: true,
            entries: audit_entries.clone(),
        };
        check_report(
            "HistoryReport",
            render_json(&history_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&history_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &history_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let inspect_error = InspectError {
            error_code: "scan_state_corrupt".to_string(),
            error: canary("inspect_err"),
            issue_id: Some(canary("inspect_issue_id")),
        };
        check_report(
            "InspectError",
            render_json(&inspect_error, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&inspect_error, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::INTERNAL_ERROR,
                &inspect_error,
                text_opts,
                &identity,
                true,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        // 4. `cli_fix` report
        let fix_report = CliFixReport {
            mode: CliFixMode::Repair,
            requested_ids: vec![canary("req_id")],
            dry_run: false,
            verify_requested: true,
            verified_modules: vec![canary("ver_mod")],
            vss: VssStatus {
                requested: true,
                success: Some(false),
                missing_aborted: true,
                message: Some(canary("vss_msg")),
            },
            plan: vec![DryRunPlanItem {
                issue_id: canary("plan_id"),
                module_id: canary("plan_mod"),
                title: canary("plan_title"),
                risk_score: RiskScore::High,
                repair_phase: RepairPhase::ComponentStore,
                repair_phase_label: canary("plan_phase_label"),
                requires_reboot: true,
                requires_allow_high_risk: true,
                deletes_files: true,
                recommended_fix: canary("plan_rec"),
                fix_steps: vec![canary("plan_step")],
                registry_keys: vec![canary("plan_reg_key")],
                backup_targets: vec![canary("plan_backup_target")],
            }],
            results: vec![FixIssueResult {
                issue_id: canary("res_id"),
                module_id: canary("res_mod"),
                title: canary("res_title"),
                risk_score: RiskScore::Medium,
                repair_phase: RepairPhase::SystemFiles,
                repair_status: RepairStatus::Failed,
                message: canary("res_msg"),
                reboot_required: true,
                verified_resolved: Some(false),
            }],
            refusals: vec![RefusalEntry {
                issue_id: canary("ref_id"),
                code: RefusalCode::HighRiskRequiresApproval,
                reason: canary("ref_reason"),
                risk_score: Some(RiskScore::High),
                advice_only: Some(false),
            }],
            failed_modules: vec![ModuleFailure {
                module_id: canary("fail_mod"),
                error: canary("fail_err"),
            }],
            redacted: true,
            exit_code: exit_code::FIX_FAILED,
        };
        check_report(
            "CliFixReport",
            render_json(&fix_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&fix_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::FIX_FAILED,
                &fix_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        // 5. `cli_safety` reports
        let backup_list = BackupListReport {
            status: "ok".to_string(),
            exit_code: exit_code::OK,
            backup_dir: canary("backup_dir"),
            backups: vec![BackupInspection {
                id: canary("backup_id"),
                timestamp: canary("backup_ts"),
                description: canary("backup_desc"),
                key_path: canary("backup_key"),
                file_path: canary("backup_file"),
                kind: BackupKind::FolderPermissions,
                expected_sha256: SHA.to_string(),
                actual_sha256: Some(SHA.to_string()),
                integrity_status: BackupIntegrityStatus::Verified,
                error: Some(canary("backup_err")),
            }],
            backups_error: Some(canary("backups_err")),
            restore_points_queried: true,
            restore_points: vec![RestorePointEntry {
                sequence: 7,
                description: canary("rp_desc"),
                created: canary("rp_created"),
            }],
            restore_points_error: Some(canary("rp_err")),
        };
        check_report(
            "BackupListReport",
            render_json(&backup_list, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&backup_list, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &backup_list,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let rollback_report = RollbackReport {
            status: "error".to_string(),
            exit_code: exit_code::FIX_FAILED,
            dry_run: true,
            backup_id: canary("rb_id"),
            would_import: false,
            imported: false,
            timestamp: Some(canary("rb_ts")),
            description: Some(canary("rb_desc")),
            key_path: Some(canary("rb_key")),
            file_path: Some(canary("rb_file")),
            expected_sha256: Some(SHA.to_string()),
            actual_sha256: Some(SHA.to_string()),
            integrity_status: Some(BackupIntegrityStatus::Sha256Mismatch),
            error_code: Some("integrity_mismatch".to_string()),
            message: Some(canary("rb_msg")),
        };
        check_report(
            "RollbackReport",
            render_json(&rollback_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&rollback_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::FIX_FAILED,
                &rollback_report,
                text_opts,
                &identity,
                true,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        let archive_report = ArchiveReport {
            status: "ok".to_string(),
            exit_code: exit_code::OK,
            action: ArchiveAction::Archive,
            issue_id: canary("arch_issue_id"),
            changed: true,
            archived_count: 1,
            entry: Some(ArchivedFinding {
                id: canary("arch_entry_id"),
                title: canary("arch_entry_title"),
                archived_at: canary("arch_entry_at"),
            }),
            error_code: None,
            message: Some(canary("arch_msg")),
        };
        check_report(
            "ArchiveReport",
            render_json(&archive_report, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_via_json(&archive_report, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::OK,
                &archive_report,
                text_opts,
                &identity,
                false,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );

        // 6. `IssueIdError`
        let id_errors = vec![
            IssueIdError::EmptySegment {
                raw: canary("empty_seg_raw"),
            },
            IssueIdError::Invalid {
                id: canary("invalid_id"),
                reason: canary("invalid_reason"),
            },
        ];
        check_report(
            "IssueIdError",
            render_json(&id_errors, true, &identity).unwrap(),
            serde_json::to_string_pretty(&redact_slice_via_json(&id_errors, &identity).unwrap())
                .unwrap(),
            render_report_outcome(
                exit_code::USAGE,
                &id_errors,
                text_opts,
                &identity,
                true,
                |r| format!("{r:?}"),
            )
            .unwrap(),
        );
    }

    #[test]
    fn redaction_contract_every_cli_enum_variant_roundtrips_under_identity_collisions() {
        use crate::cli::command::IssueIdError;
        use crate::cli_fix::DryRunPlanItem;
        use crate::cli_inspect::{HistoryReport, ListModulesReport, ModuleInfo};
        use crate::engine::scan_diff::{ScanDiff, SnapshotIssue};
        use crate::safety::reg_backup::BackupKind;
        use std::collections::BTreeSet;

        // Exhaustive variant inventories for every serialized enum in CLI reports.
        // The exhaustive `match` checks ensure adding a new variant anywhere
        // forces this contract test to cover it.
        let all_severities = [Severity::Critical, Severity::Warning, Severity::Info];
        for v in all_severities {
            match v {
                Severity::Critical | Severity::Warning | Severity::Info => {}
            }
        }

        let all_risk_scores = [RiskScore::Low, RiskScore::Medium, RiskScore::High];
        for v in all_risk_scores {
            match v {
                RiskScore::Low | RiskScore::Medium | RiskScore::High => {}
            }
        }

        let all_benefits = [
            RepairBenefit::Updates,
            RepairBenefit::SystemFiles,
            RepairBenefit::Internet,
            RepairBenefit::Devices,
            RepairBenefit::OpenGl,
            RepairBenefit::WindowsParts,
            RepairBenefit::Recovery,
            RepairBenefit::Disk,
            RepairBenefit::Clock,
            RepairBenefit::Leftovers,
            RepairBenefit::Memory,
            RepairBenefit::FreshStart,
        ];
        for v in all_benefits {
            match v {
                RepairBenefit::Updates
                | RepairBenefit::SystemFiles
                | RepairBenefit::Internet
                | RepairBenefit::Devices
                | RepairBenefit::OpenGl
                | RepairBenefit::WindowsParts
                | RepairBenefit::Recovery
                | RepairBenefit::Disk
                | RepairBenefit::Clock
                | RepairBenefit::Leftovers
                | RepairBenefit::Memory
                | RepairBenefit::FreshStart => {}
            }
        }

        let all_paces = [RepairPace::Quick, RepairPace::Minutes, RepairPace::Long];
        for v in all_paces {
            match v {
                RepairPace::Quick | RepairPace::Minutes | RepairPace::Long => {}
            }
        }

        let all_phases = [
            RepairPhase::NetworkAndTime,
            RepairPhase::PoliciesAndServices,
            RepairPhase::StorageAndCleanup,
            RepairPhase::ComponentStore,
            RepairPhase::SystemFiles,
            RepairPhase::RebootAndRemaining,
        ];
        for v in all_phases {
            match v {
                RepairPhase::NetworkAndTime
                | RepairPhase::PoliciesAndServices
                | RepairPhase::StorageAndCleanup
                | RepairPhase::ComponentStore
                | RepairPhase::SystemFiles
                | RepairPhase::RebootAndRemaining => {}
            }
        }

        let all_module_statuses = [
            ModuleStatus::Idle,
            ModuleStatus::Scanning,
            ModuleStatus::Passed,
            ModuleStatus::Warning(1),
            ModuleStatus::Critical(2),
            ModuleStatus::Failed("err".to_string()),
        ];
        for v in &all_module_statuses {
            match v {
                ModuleStatus::Idle
                | ModuleStatus::Scanning
                | ModuleStatus::Passed
                | ModuleStatus::Warning(_)
                | ModuleStatus::Critical(_)
                | ModuleStatus::Failed(_) => {}
            }
        }

        let all_fix_modes = [CliFixMode::DryRun, CliFixMode::Repair, CliFixMode::Refused];
        for v in all_fix_modes {
            match v {
                CliFixMode::DryRun | CliFixMode::Repair | CliFixMode::Refused => {}
            }
        }

        let all_refusal_codes = [
            RefusalCode::InvalidFixId,
            RefusalCode::UnknownIssue,
            RefusalCode::AdviceOnly,
            RefusalCode::HighRiskRequiresApproval,
            RefusalCode::AlreadyFixed,
            RefusalCode::RebootPending,
            RefusalCode::Cancelled,
        ];
        for v in all_refusal_codes {
            match v {
                RefusalCode::InvalidFixId
                | RefusalCode::UnknownIssue
                | RefusalCode::AdviceOnly
                | RefusalCode::HighRiskRequiresApproval
                | RefusalCode::AlreadyFixed
                | RefusalCode::RebootPending
                | RefusalCode::Cancelled => {}
            }
        }

        let all_repair_statuses = [
            RepairStatus::Fixed,
            RepairStatus::NothingToRemove,
            RepairStatus::RebootPending,
            RepairStatus::Failed,
            RepairStatus::SkippedVssMissing,
            RepairStatus::Cancelled,
        ];
        for v in all_repair_statuses {
            match v {
                RepairStatus::Fixed
                | RepairStatus::NothingToRemove
                | RepairStatus::RebootPending
                | RepairStatus::Failed
                | RepairStatus::SkippedVssMissing
                | RepairStatus::Cancelled => {}
            }
        }

        let all_backup_kinds = [
            BackupKind::Registry,
            BackupKind::FolderPermissions,
            BackupKind::AbsentRegistryKey,
        ];
        for v in all_backup_kinds {
            match v {
                BackupKind::Registry
                | BackupKind::FolderPermissions
                | BackupKind::AbsentRegistryKey => {}
            }
        }

        let all_integrity_statuses = [
            BackupIntegrityStatus::Verified,
            BackupIntegrityStatus::Sha256Mismatch,
            BackupIntegrityStatus::FileMissing,
            BackupIntegrityStatus::ContentInvalid,
            BackupIntegrityStatus::Unreadable,
        ];
        for v in all_integrity_statuses {
            match v {
                BackupIntegrityStatus::Verified
                | BackupIntegrityStatus::Sha256Mismatch
                | BackupIntegrityStatus::FileMissing
                | BackupIntegrityStatus::ContentInvalid
                | BackupIntegrityStatus::Unreadable => {}
            }
        }

        let all_archive_actions = [ArchiveAction::Archive, ArchiveAction::Unarchive];
        for v in all_archive_actions {
            match v {
                ArchiveAction::Archive | ArchiveAction::Unarchive => {}
            }
        }

        let all_issue_id_errors = [
            IssueIdError::Empty,
            IssueIdError::EmptySegment {
                raw: "a,,b".to_string(),
            },
            IssueIdError::Invalid {
                id: "bad".to_string(),
                reason: "invalid".to_string(),
            },
        ];
        for v in &all_issue_id_errors {
            match v {
                IssueIdError::Empty
                | IssueIdError::EmptySegment { .. }
                | IssueIdError::Invalid { .. } => {}
            }
        }

        // Extract every serialized enum string/tag token directly from serde JSON.
        fn extract_enum_tokens<T: Serialize>(items: &[T], out: &mut BTreeSet<String>) {
            for item in items {
                match serde_json::to_value(item).unwrap() {
                    serde_json::Value::String(s) => {
                        out.insert(s);
                    }
                    serde_json::Value::Object(map) => {
                        if let Some(serde_json::Value::String(code)) = map.get("code") {
                            out.insert(code.clone());
                        } else {
                            for key in map.keys() {
                                out.insert(key.clone());
                            }
                        }
                    }
                    other => panic!("unexpected enum JSON shape: {other}"),
                }
            }
        }

        let mut tokens = BTreeSet::new();
        extract_enum_tokens(&all_severities, &mut tokens);
        extract_enum_tokens(&all_risk_scores, &mut tokens);
        extract_enum_tokens(&all_benefits, &mut tokens);
        extract_enum_tokens(&all_paces, &mut tokens);
        extract_enum_tokens(&all_phases, &mut tokens);
        extract_enum_tokens(&all_module_statuses, &mut tokens);
        extract_enum_tokens(&all_fix_modes, &mut tokens);
        extract_enum_tokens(&all_refusal_codes, &mut tokens);
        extract_enum_tokens(&all_repair_statuses, &mut tokens);
        extract_enum_tokens(&all_backup_kinds, &mut tokens);
        extract_enum_tokens(&all_integrity_statuses, &mut tokens);
        extract_enum_tokens(&all_archive_actions, &mut tokens);
        extract_enum_tokens(&all_issue_id_errors, &mut tokens);

        // Sanity-check key enum tokens across every CLI domain were extracted.
        for sentinel in [
            "Critical",
            "NetworkAndTime",
            "Passed",
            "Failed",
            "high_risk_requires_approval",
            "nothing_to_remove",
            "registry",
            "folder_permissions",
            "absent_registry_key",
            "sha256_mismatch",
            "unarchive",
            "empty_segment",
        ] {
            assert!(tokens.contains(sentinel), "missing enum token '{sentinel}'");
        }

        const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        fn assert_roundtrips<T: Serialize + DeserializeOwned>(
            label: &str,
            token: &str,
            role: &str,
            report: &T,
            identity: &Identity,
        ) -> (T, T) {
            let via_value: T = redact_value_into(report, identity).unwrap_or_else(|e| {
                panic!("{label} failed redact_value_into for {role}='{token}': {e}")
            });
            let json = render_json(report, true, identity)
                .unwrap_or_else(|e| panic!("{label} failed render_json for {role}='{token}': {e}"));
            let from_json: T = serde_json::from_str(&json).unwrap_or_else(|e| {
                panic!("{label} failed JSON deserialize for {role}='{token}': {e}\n{json}")
            });
            (via_value, from_json)
        }

        for token in &tokens {
            let role_identities = [
                (
                    "user",
                    Identity {
                        profile: format!(r"C:\Users\{token}"),
                        user: token.clone(),
                        computer: "OTHERHOST".to_string(),
                        domain: "OTHERDOM".to_string(),
                    },
                ),
                (
                    "computer",
                    Identity {
                        profile: r"C:\Users\OtherUser".to_string(),
                        user: "OtherUser".to_string(),
                        computer: token.clone(),
                        domain: "OTHERDOM".to_string(),
                    },
                ),
                (
                    "domain",
                    Identity {
                        profile: r"C:\Users\OtherUser".to_string(),
                        user: "OtherUser".to_string(),
                        computer: "OTHERHOST".to_string(),
                        domain: token.clone(),
                    },
                ),
            ];

            for (role, identity) in &role_identities {
                let probe = format!("Detail mentioning {token} token");

                // 1. `Issue` covering all Severity, RiskScore, RepairBenefit, RepairPace, RepairPhase.
                let issues: Vec<Issue> = all_benefits
                    .iter()
                    .enumerate()
                    .map(|(i, &benefit)| {
                        Issue::new(
                            format!("iss_{i}"),
                            "network",
                            probe.clone(),
                            "Network",
                            all_severities[i % all_severities.len()],
                            all_risk_scores[i % all_risk_scores.len()],
                            probe.clone(),
                            probe.clone(),
                            probe.clone(),
                            vec![probe.clone()],
                        )
                        .with_benefit(benefit)
                        .with_pace(all_paces[i % all_paces.len()])
                        .with_repair_phase(all_phases[i % all_phases.len()])
                    })
                    .collect();
                let (red_issues, json_issues) =
                    assert_roundtrips("Vec<Issue>", token, role, &issues, identity);
                for ((orig, r1), r2) in issues.iter().zip(&red_issues).zip(&json_issues) {
                    assert_eq!(r1.severity, orig.severity, "{role}={token}");
                    assert_eq!(r2.severity, orig.severity, "{role}={token}");
                    assert_eq!(r1.risk_score, orig.risk_score, "{role}={token}");
                    assert_eq!(r1.benefit, orig.benefit, "{role}={token}");
                    assert_eq!(r1.pace, orig.pace, "{role}={token}");
                    assert_eq!(r1.repair_phase, orig.repair_phase, "{role}={token}");
                    assert_ne!(r1.title, probe, "{role}={token} must scrub free text");
                }

                // 2. `ScanDiff` covering all Severity variants.
                let scan_diff = ScanDiff {
                    previous_timestamp: "2026-12-23 10:00:00".to_string(),
                    previous_health_score: 70,
                    current_timestamp: "2026-12-23 12:00:00".to_string(),
                    current_health_score: 85,
                    resolved: vec![SnapshotIssue {
                        id: "r1".to_string(),
                        module_id: "net".to_string(),
                        title: probe.clone(),
                        severity: Severity::Critical,
                    }],
                    persisting: vec![SnapshotIssue {
                        id: "p1".to_string(),
                        module_id: "net".to_string(),
                        title: probe.clone(),
                        severity: Severity::Warning,
                    }],
                    new: vec![SnapshotIssue {
                        id: "n1".to_string(),
                        module_id: "net".to_string(),
                        title: probe.clone(),
                        severity: Severity::Info,
                    }],
                };
                let (r_diff, j_diff) =
                    assert_roundtrips("ScanDiff", token, role, &scan_diff, identity);
                assert_eq!(r_diff.resolved[0].severity, Severity::Critical);
                assert_eq!(j_diff.persisting[0].severity, Severity::Warning);
                assert_eq!(j_diff.new[0].severity, Severity::Info);

                // 3. `StatusReport` covering all ModuleStatus, Severity, RiskScore variants.
                let status_report = StatusReport {
                    timestamp: "2026-12-23 12:00:00".to_string(),
                    health_score: 70,
                    scan_duration_secs: Some(4),
                    reboot_pending: false,
                    reboot_reason: Some(probe.clone()),
                    pending_restart_issue_ids: Vec::new(),
                    counts: StatusCounts {
                        total: 3,
                        open: 3,
                        open_critical: 1,
                        open_warning: 1,
                        open_info: 1,
                        advice_only: 0,
                        fixed: 0,
                        reboot_pending: 0,
                        failed: 0,
                        archived: 0,
                    },
                    issues: all_severities
                        .iter()
                        .zip(all_risk_scores)
                        .enumerate()
                        .map(|(i, (&sev, risk))| StatusIssueSummary {
                            id: format!("st_{i}"),
                            module: "network".to_string(),
                            title: probe.clone(),
                            severity: sev,
                            risk_score: risk,
                            status: "OPEN".to_string(),
                            advice_only: false,
                            requires_reboot: false,
                            is_reboot_pending: false,
                            is_fixed: false,
                            fix_error: None,
                        })
                        .collect(),
                    module_statuses: all_module_statuses
                        .iter()
                        .enumerate()
                        .map(|(i, st)| ModuleStatusEntry {
                            id: format!("m_{i}"),
                            name: "Module".to_string(),
                            icon: "*".to_string(),
                            status: match st {
                                ModuleStatus::Failed(_) => ModuleStatus::Failed(probe.clone()),
                                other => other.clone(),
                            },
                        })
                        .collect(),
                    not_checked: Vec::new(),
                    scan_diff: Some(scan_diff.clone()),
                };
                let (r_status, j_status) =
                    assert_roundtrips("StatusReport", token, role, &status_report, identity);
                assert_eq!(
                    r_status.module_statuses.len(),
                    all_module_statuses.len(),
                    "{role}={token}"
                );
                assert_eq!(
                    j_status.module_statuses[2].status,
                    ModuleStatus::Passed,
                    "{role}={token}"
                );

                // 4. `ShowIssueReport`, `ListModulesReport`, `HistoryReport`, `InspectError`.
                let show_reports: Vec<ShowIssueReport> = all_phases
                    .iter()
                    .enumerate()
                    .map(|(i, &phase)| ShowIssueReport {
                        scan_timestamp: "2026-12-23 12:00:00".to_string(),
                        id: format!("sh_{i}"),
                        module: "network".to_string(),
                        title: probe.clone(),
                        category: "Network".to_string(),
                        severity: all_severities[i % all_severities.len()],
                        risk_score: all_risk_scores[i % all_risk_scores.len()],
                        repair_phase: phase,
                        repair_phase_label: phase.label().to_string(),
                        status: "OPEN".to_string(),
                        description: probe.clone(),
                        technical_details: probe.clone(),
                        recommended_fix: probe.clone(),
                        fix_steps: Vec::new(),
                        default_selected: true,
                        is_fixed: false,
                        requires_reboot: false,
                        is_reboot_pending: false,
                        advice_only: false,
                        is_repairable: true,
                        archived: false,
                        fix_error: None,
                        nothing_to_remove: None,
                        reclaimable_bytes: None,
                        benefit: Some(all_benefits[i % all_benefits.len()]),
                        pace: Some(all_paces[i % all_paces.len()]),
                        frees_unmeasured: false,
                        deletes_files: false,
                        deselect_on_failure: false,
                        timestamp: "2026-12-23 12:00:00".to_string(),
                    })
                    .collect();
                assert_roundtrips("Vec<ShowIssueReport>", token, role, &show_reports, identity);

                let list_modules = ListModulesReport {
                    count: 1,
                    modules: vec![ModuleInfo {
                        id: "network".to_string(),
                        name: "Network".to_string(),
                        description: probe.clone(),
                    }],
                };
                assert_roundtrips("ListModulesReport", token, role, &list_modules, identity);

                let history = HistoryReport {
                    limit: 20,
                    returned: 1,
                    truncated: false,
                    history_found: true,
                    entries: vec![AuditEntry {
                        timestamp: "2026-12-23 12:00:00".to_string(),
                        action_type: "FIX".to_string(),
                        module_id: "network".to_string(),
                        title: probe.clone(),
                        status: "SUCCESS".to_string(),
                        details: probe.clone(),
                        duration_ms: Some(10),
                    }],
                };
                assert_roundtrips("HistoryReport", token, role, &history, identity);

                let inspect_err = InspectError {
                    error_code: "scan_state_missing".to_string(),
                    error: probe.clone(),
                    issue_id: None,
                };
                assert_roundtrips("InspectError", token, role, &inspect_err, identity);

                // 5. `CliFixReport` covering all CliFixMode, RepairStatus, RefusalCode, RiskScore, RepairPhase.
                let fix_reports: Vec<CliFixReport> = all_fix_modes
                    .iter()
                    .map(|&mode| CliFixReport {
                        mode,
                        requested_ids: vec!["net_dns".to_string()],
                        dry_run: mode == CliFixMode::DryRun,
                        verify_requested: false,
                        verified_modules: Vec::new(),
                        vss: VssStatus {
                            requested: false,
                            success: None,
                            missing_aborted: false,
                            message: Some(probe.clone()),
                        },
                        plan: all_phases
                            .iter()
                            .enumerate()
                            .map(|(i, &phase)| DryRunPlanItem {
                                issue_id: format!("p_{i}"),
                                module_id: "network".to_string(),
                                title: probe.clone(),
                                risk_score: all_risk_scores[i % all_risk_scores.len()],
                                repair_phase: phase,
                                repair_phase_label: phase.label().to_string(),
                                requires_reboot: false,
                                requires_allow_high_risk: false,
                                deletes_files: false,
                                recommended_fix: probe.clone(),
                                fix_steps: Vec::new(),
                                registry_keys: Vec::new(),
                                backup_targets: Vec::new(),
                            })
                            .collect(),
                        results: all_repair_statuses
                            .iter()
                            .enumerate()
                            .map(|(i, &st)| FixIssueResult {
                                issue_id: format!("r_{i}"),
                                module_id: "network".to_string(),
                                title: probe.clone(),
                                risk_score: all_risk_scores[i % all_risk_scores.len()],
                                repair_phase: all_phases[i % all_phases.len()],
                                repair_status: st,
                                message: probe.clone(),
                                reboot_required: false,
                                verified_resolved: Some(true),
                            })
                            .collect(),
                        refusals: all_refusal_codes
                            .iter()
                            .enumerate()
                            .map(|(i, &code)| RefusalEntry {
                                issue_id: format!("ref_{i}"),
                                code,
                                reason: probe.clone(),
                                risk_score: Some(all_risk_scores[i % all_risk_scores.len()]),
                                advice_only: Some(false),
                            })
                            .collect(),
                        failed_modules: Vec::new(),
                        redacted: true,
                        exit_code: exit_code::OK,
                    })
                    .collect();
                let (r_fix, j_fix) =
                    assert_roundtrips("Vec<CliFixReport>", token, role, &fix_reports, identity);
                for ((orig, rf), jf) in fix_reports.iter().zip(&r_fix).zip(&j_fix) {
                    assert_eq!(rf.mode, orig.mode, "{role}={token}");
                    assert_eq!(jf.mode, orig.mode, "{role}={token}");
                }

                // 6. `BackupListReport` covering all BackupKind and BackupIntegrityStatus variants.
                let backup_list = BackupListReport {
                    status: "ok".to_string(),
                    exit_code: exit_code::OK,
                    backup_dir: r"C:\ProgramData\WinMedic\backups".to_string(),
                    backups: all_integrity_statuses
                        .iter()
                        .enumerate()
                        .map(|(i, &integrity)| BackupInspection {
                            id: format!("b_{i}.reg"),
                            timestamp: "2026-12-23 12:00:00".to_string(),
                            description: probe.clone(),
                            key_path: r"HKLM\SOFTWARE\WinMedic".to_string(),
                            file_path: format!(r"C:\ProgramData\WinMedic\backups\b_{i}.reg"),
                            kind: all_backup_kinds[i % all_backup_kinds.len()],
                            expected_sha256: SHA.to_string(),
                            actual_sha256: Some(SHA.to_string()),
                            integrity_status: integrity,
                            error: None,
                        })
                        .collect(),
                    backups_error: None,
                    restore_points_queried: false,
                    restore_points: Vec::new(),
                    restore_points_error: None,
                };
                let (r_bl, j_bl) =
                    assert_roundtrips("BackupListReport", token, role, &backup_list, identity);
                for ((orig, rb), jb) in backup_list
                    .backups
                    .iter()
                    .zip(&r_bl.backups)
                    .zip(&j_bl.backups)
                {
                    assert_eq!(rb.kind, orig.kind, "{role}={token}");
                    assert_eq!(jb.kind, orig.kind, "{role}={token}");
                    assert_eq!(rb.integrity_status, orig.integrity_status, "{role}={token}");
                }

                // 7. `RollbackReport` covering all BackupIntegrityStatus variants.
                let rollbacks: Vec<RollbackReport> = all_integrity_statuses
                    .iter()
                    .enumerate()
                    .map(|(i, &integrity)| RollbackReport {
                        status: "ok".to_string(),
                        exit_code: exit_code::OK,
                        dry_run: true,
                        backup_id: format!("b_{i}.reg"),
                        would_import: true,
                        imported: false,
                        timestamp: Some("2026-12-23 12:00:00".to_string()),
                        description: Some(probe.clone()),
                        key_path: None,
                        file_path: None,
                        expected_sha256: Some(SHA.to_string()),
                        actual_sha256: Some(SHA.to_string()),
                        integrity_status: Some(integrity),
                        error_code: None,
                        message: Some(probe.clone()),
                    })
                    .collect();
                assert_roundtrips("Vec<RollbackReport>", token, role, &rollbacks, identity);

                // 8. `ArchiveReport` covering all ArchiveAction variants.
                let archives: Vec<ArchiveReport> = all_archive_actions
                    .iter()
                    .map(|&action| ArchiveReport {
                        status: "ok".to_string(),
                        exit_code: exit_code::OK,
                        action,
                        issue_id: "net_dns".to_string(),
                        changed: true,
                        archived_count: 1,
                        entry: None,
                        error_code: None,
                        message: Some(probe.clone()),
                    })
                    .collect();
                let (r_arch, j_arch) =
                    assert_roundtrips("Vec<ArchiveReport>", token, role, &archives, identity);
                for ((orig, ra), ja) in archives.iter().zip(&r_arch).zip(&j_arch) {
                    assert_eq!(ra.action, orig.action, "{role}={token}");
                    assert_eq!(ja.action, orig.action, "{role}={token}");
                }

                // 9. `IssueIdError` covering all variants.
                assert_roundtrips(
                    "Vec<IssueIdError>",
                    token,
                    role,
                    &all_issue_id_errors,
                    identity,
                );
            }
        }
    }
}
