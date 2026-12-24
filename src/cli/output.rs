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
}
