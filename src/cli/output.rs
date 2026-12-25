//! Shared CLI output options, unified outcome emission, and enum-safe redaction.
//!
//! Routes `--json` / `--redact` rendering and stream emission through one contract
//! so privacy scrubbing never corrupts JSON enum tokens, codes, or SHA-256 digests.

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
    /// Scrub usernames, hosts, domains, profile paths, SIDs, and URL secrets (`--redact`).
    pub redact: bool,
}

/// Unified stdout/stderr/exit-code outcome returned by CLI command handlers.
/// In `--json` mode, payloads always go to `stdout` so pipes receive valid JSON.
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

    /// Emit non-empty `stdout` / `stderr` to process streams and return `exit_code`.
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

    /// Emit non-empty `stdout` / `stderr` to explicit writers and return `exit_code`.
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

/// JSON keys whose direct string values are enum variants, status/error codes,
/// or SHA-256 digests and must survive identity collisions during redaction.
/// Object values (e.g. `ModuleStatus::Failed(msg)`) still recurse into inner text.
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

/// Scrub sensitive identity tokens from plain text using [`Identity::scrub_for_sharing`].
pub fn redact_text(text: &str, identity: &Identity) -> String {
    identity.scrub_for_sharing(text)
}

/// Conditionally scrub `text` when `redact` is `true`, borrowing otherwise.
pub fn redact_str<'a>(text: &'a str, redact: bool, identity: &Identity) -> Cow<'a, str> {
    if redact {
        Cow::Owned(redact_text(text, identity))
    } else {
        Cow::Borrowed(text)
    }
}

/// Recursively scrub free-text JSON strings while keeping object keys,
/// primitives, and direct strings under `PROTECTED_JSON_STRING_KEYS` intact.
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

/// Serialize `value` to pretty JSON, applying enum-safe redaction when `redact` is `true`.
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

/// Failure returned when JSON round-trip redaction fails; callers must fail closed.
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

/// Round-trip `value` through `serde_json::Value` with enum-safe redaction.
/// Fails closed with [`RedactionError`] so unredacted values never leak on error.
pub fn redact_value_into<S: Serialize + ?Sized, D: DeserializeOwned>(
    value: &S,
    identity: &Identity,
) -> Result<D, RedactionError> {
    let mut json =
        serde_json::to_value(value).map_err(|e| RedactionError::Serialize(e.to_string()))?;
    redact_json_value(&mut json, identity);
    serde_json::from_value(json).map_err(|e| RedactionError::Deserialize(e.to_string()))
}

/// Redact a typed value via JSON round-trip, failing closed on error.
pub fn redact_via_json<T: Serialize + DeserializeOwned>(
    value: &T,
    identity: &Identity,
) -> Result<T, RedactionError> {
    redact_value_into(value, identity)
}

/// Redact a slice of typed values via JSON round-trip, failing closed on error.
pub fn redact_slice_via_json<T: Serialize + DeserializeOwned>(
    items: &[T],
    identity: &Identity,
) -> Result<Vec<T>, RedactionError> {
    redact_value_into(items, identity)
}

/// Render a report as pretty JSON (always `stdout`) or text (`stderr` when `text_is_error`).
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
    use crate::cli::command::IssueIdError;
    use crate::cli_fix::{CliFixMode, CliFixReport, RefusalCode, RepairStatus};
    use crate::cli_inspect::{
        HistoryReport, InspectError, ListModulesReport, ShowIssueReport, StatusReport,
    };
    use crate::cli_safety::{
        ArchiveReport, BackupIntegrityStatus, BackupListReport, RollbackReport,
    };
    use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
    use crate::engine::issue::Issue;
    use crate::engine::reporter::{DiagnosticReporter, REDACTED_HOSTNAME, ReportInput};
    use crate::engine::scan_diff::ScanDiff;
    use crate::modules::ModuleStatus;
    use crate::safety::audit::AuditEntry;
    use serde_json::{Value, json};

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ISSUE_J: &str = r#"{"id":"$P","module_id":"$P","title":"$P","category":"$P","severity":"Critical","risk_score":"High","description":"$P","technical_details":"$P","recommended_fix":"$P","fix_steps":["$P"],"default_selected":true,"is_selected":true,"is_fixed":false,"requires_reboot":false,"advice_only":false,"fix_error":"$P","nothing_to_remove":"$P","reclaimable_bytes":1024,"benefit":"Internet","pace":"Quick","repair_phase":"NetworkAndTime","frees_unmeasured":false,"deletes_files":false,"deselect_on_failure":false,"timestamp":"$P"}"#;
    const DIFF_J: &str = r#"{"previous_timestamp":"$P","previous_health_score":60,"current_timestamp":"$P","current_health_score":80,"resolved":[{"id":"$P","module_id":"$P","title":"$P","severity":"Critical"}],"persisting":[{"id":"$P","module_id":"$P","title":"$P","severity":"Warning"}],"new":[{"id":"$P","module_id":"$P","title":"$P","severity":"Info"}]}"#;
    const STATUS_J: &str = r#"{"timestamp":"$P","health_score":65,"scan_duration_secs":9,"reboot_pending":true,"reboot_reason":"$P","pending_restart_issue_ids":["$P"],"counts":{"total":1,"open":1,"open_critical":1,"open_warning":0,"open_info":0,"advice_only":0,"fixed":0,"reboot_pending":1,"failed":1,"archived":0},"issues":[{"id":"$P","module":"$P","title":"$P","severity":"Critical","risk_score":"Medium","status":"FAILED","advice_only":false,"requires_reboot":true,"is_reboot_pending":true,"is_fixed":false,"fix_error":"$P"}],"module_statuses":[{"id":"$P","name":"$P","icon":"$P","status":"Passed"},{"id":"$P","name":"$P","icon":"$P","status":{"Failed":"$P"}}],"not_checked":[{"module_id":"$P","note":"$P"}],"scan_diff":null}"#;
    const SHOW_J: &str = r#"{"scan_timestamp":"$P","id":"$P","module":"$P","title":"$P","category":"$P","severity":"Warning","risk_score":"Low","repair_phase":"StorageAndCleanup","repair_phase_label":"$P","status":"OPEN","description":"$P","technical_details":"$P","recommended_fix":"$P","fix_steps":["$P"],"default_selected":true,"is_fixed":false,"requires_reboot":false,"is_reboot_pending":false,"advice_only":false,"is_repairable":true,"archived":false,"fix_error":"$P","nothing_to_remove":"$P","reclaimable_bytes":1024,"benefit":"Disk","pace":"Minutes","frees_unmeasured":false,"deletes_files":true,"deselect_on_failure":false,"timestamp":"$P"}"#;
    const FIX_J: &str = r#"{"mode":"repair","requested_ids":["$P"],"dry_run":false,"verify_requested":true,"verified_modules":["$P"],"vss":{"requested":true,"success":false,"missing_aborted":true,"message":"$P"},"plan":[{"issue_id":"$P","module_id":"$P","title":"$P","risk_score":"High","repair_phase":"ComponentStore","repair_phase_label":"$P","requires_reboot":true,"requires_allow_high_risk":true,"deletes_files":true,"recommended_fix":"$P","fix_steps":["$P"],"registry_keys":["$P"],"backup_targets":["$P"]}],"results":[{"issue_id":"$P","module_id":"$P","title":"$P","risk_score":"Medium","repair_phase":"SystemFiles","repair_status":"failed","message":"$P","reboot_required":true,"verified_resolved":false}],"refusals":[{"issue_id":"$P","code":"high_risk_requires_approval","reason":"$P","risk_score":"High","advice_only":false}],"failed_modules":[{"module_id":"$P","error":"$P"}],"redacted":true,"exit_code":2}"#;
    const BACKUPS_J: &str = r#"{"status":"ok","exit_code":0,"backup_dir":"$P","backups":[{"id":"$P","timestamp":"$P","description":"$P","key_path":"$P","file_path":"$P","kind":"folder_permissions","expected_sha256":"$SHA","actual_sha256":"$SHA","integrity_status":"verified","error":"$P"}],"backups_error":"$P","restore_points_queried":true,"restore_points":[{"sequence":7,"description":"$P","created":"$P"}],"restore_points_error":"$P"}"#;
    const ROLLBACK_J: &str = r#"{"status":"error","exit_code":2,"dry_run":true,"backup_id":"$P","would_import":false,"imported":false,"timestamp":"$P","description":"$P","key_path":"$P","file_path":"$P","expected_sha256":"$SHA","actual_sha256":"$SHA","integrity_status":"sha256_mismatch","error_code":"integrity_mismatch","message":"$P"}"#;
    const ARCHIVE_J: &str = r#"{"status":"ok","exit_code":0,"action":"archive","issue_id":"$P","changed":true,"archived_count":1,"entry":{"id":"$P","title":"$P","archived_at":"$P"},"error_code":null,"message":"$P"}"#;
    const MODS_J: &str = r#"{"count":1,"modules":[{"id":"$P","name":"$P","description":"$P"}]}"#;
    const HIST_J: &str = r#"{"limit":20,"returned":1,"truncated":false,"history_found":true,"entries":[{"timestamp":"$P","action_type":"FIX","module_id":"$P","title":"$P","status":"SUCCESS","details":"$P","duration_ms":42}]}"#;
    const ERR_J: &str = r#"{"error_code":"scan_state_corrupt","error":"$P","issue_id":"$P"}"#;
    const IDERR_J: &str =
        r#"[{"code":"empty_segment","raw":"$P"},{"code":"invalid","id":"$P","reason":"$P"}]"#;
    const ENUM_TOKENS: &[&str] = &[
        "Critical",
        "Warning",
        "Info",
        "Low",
        "Medium",
        "High",
        "Updates",
        "SystemFiles",
        "Internet",
        "Devices",
        "OpenGl",
        "WindowsParts",
        "Recovery",
        "Disk",
        "Clock",
        "Leftovers",
        "Memory",
        "FreshStart",
        "Quick",
        "Minutes",
        "Long",
        "NetworkAndTime",
        "PoliciesAndServices",
        "StorageAndCleanup",
        "ComponentStore",
        "RebootAndRemaining",
        "Idle",
        "Scanning",
        "Passed",
        "Failed",
        "dry_run",
        "repair",
        "refused",
        "invalid_fix_id",
        "unknown_issue",
        "advice_only",
        "high_risk_requires_approval",
        "already_fixed",
        "reboot_pending",
        "cancelled",
        "fixed",
        "nothing_to_remove",
        "failed",
        "skipped_vss_missing",
        "registry",
        "folder_permissions",
        "absent_registry_key",
        "verified",
        "sha256_mismatch",
        "file_missing",
        "content_invalid",
        "unreadable",
        "archive",
        "unarchive",
        "empty",
        "empty_segment",
        "invalid",
    ];

    fn id(u: &str, c: &str, d: &str, p: &str) -> Identity {
        Identity {
            profile: format!(r"C:\Users\{p}"),
            user: u.into(),
            computer: c.into(),
            domain: d.into(),
        }
    }

    fn j(tpl: &str, p: &str) -> Value {
        let ep = serde_json::to_string(p).unwrap();
        serde_json::from_str(&tpl.replace("\"$P\"", &ep).replace("$SHA", SHA)).unwrap()
    }

    #[test]
    fn cli_outcome_emit_to_routes_stdout_stderr_and_exit_codes() {
        let (ok, u, ic, w) = (
            exit_code::OK,
            exit_code::USAGE,
            exit_code::INTERNAL_ERROR,
            exit_code::WARNINGS,
        );
        let none = CliOutcome {
            exit_code: ok,
            stdout: None,
            stderr: None,
        };
        for (case, o, c, eo, ee, e) in [
            (
                "stdout",
                CliOutcome::stdout(ok, "ok"),
                ok,
                "ok\n",
                "",
                false,
            ),
            ("stderr", CliOutcome::stderr(u, "e"), u, "", "e\n", true),
            (
                "both",
                CliOutcome::both(ic, "s", "d"),
                ic,
                "s\n",
                "d\n",
                true,
            ),
            ("none", none, ok, "", "", false),
            ("empty", CliOutcome::both(w, "", ""), w, "", "", true),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(o.emit_to(&mut out, &mut err), c, "{case}");
            assert_eq!(o.is_error(), e, "{case}");
            assert_eq!(
                (
                    String::from_utf8(out).unwrap().as_str(),
                    String::from_utf8(err).unwrap().as_str()
                ),
                (eo, ee),
                "{case}"
            );
        }
    }

    #[test]
    fn redact_via_json_fails_closed_on_ser_and_de_errors() {
        use serde::Deserialize;
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Tag {
            AlphaVariant,
        }
        #[derive(Debug, Serialize, Deserialize)]
        struct Bad {
            unprotected_tag: Tag,
            secret: String,
        }
        struct FailSer;
        impl Serialize for FailSer {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }
        impl<'de> Deserialize<'de> for FailSer {
            fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
                Ok(Self)
            }
        }
        let who = id("alpha_variant", "HOST", "DOM", "alpha_variant");
        let bad = Bad {
            unprotected_tag: Tag::AlphaVariant,
            secret: "x".into(),
        };
        assert!(matches!(
            redact_via_json(&bad, &who),
            Err(RedactionError::Deserialize(_))
        ));
        assert!(matches!(
            redact_slice_via_json(&[bad], &who),
            Err(RedactionError::Deserialize(_))
        ));
        assert!(matches!(
            redact_via_json(&FailSer, &who),
            Err(RedactionError::Serialize(_))
        ));
        assert!(matches!(
            redact_slice_via_json(&[FailSer], &who),
            Err(RedactionError::Serialize(_))
        ));
    }

    #[test]
    fn redaction_contract_zero_canary_leaks_and_enum_roundtrip() {
        const CANARY: [&str; 4] = ["CANARYHOST", "CANARYUSER", "CANARYPATH", "CANARYDOM"];
        let who = id("CANARYUSER", "CANARYHOST", "CANARYDOM", "CANARYPATH");
        let p = r"CANARYHOST CANARYDOM\CANARYUSER C:\Users\CANARYPATH\leak.log";
        let no_leaks = |s: &str, text: &str| {
            let low = text.to_lowercase();
            for t in CANARY {
                assert!(!low.contains(&t.to_lowercase()), "{s} leaked {t}");
            }
        };
        let opts = OutputOptions {
            json: false,
            redact: true,
        };
        macro_rules! check_rep {
            ($lbl:expr, $ty:ty, $val:expr, $err:expr) => {{
                let t: $ty =
                    serde_json::from_value($val).unwrap_or_else(|e| panic!("{}: {e}", $lbl));
                let jo = render_json(&t, true, &who).unwrap();
                let rt = serde_json::to_string_pretty(&redact_via_json(&t, &who).unwrap()).unwrap();
                let tx = render_report_outcome(exit_code::OK, &t, opts, &who, $err, |r| {
                    format!("{r:?}")
                })
                .unwrap();
                no_leaks(&format!("{}_json", $lbl), &jo);
                no_leaks(&format!("{}_rt", $lbl), &rt);
                for s in [tx.stdout, tx.stderr].into_iter().flatten() {
                    no_leaks(&format!("{}_text", $lbl), &s);
                }
            }};
        }

        let issue: Issue = serde_json::from_value(j(ISSUE_J, p)).unwrap();
        let diff: ScanDiff = serde_json::from_value(j(DIFF_J, p)).unwrap();
        let audit: AuditEntry = serde_json::from_value(j(r#"{"timestamp":"$P","action_type":"FIX","module_id":"$P","title":"$P","status":"SUCCESS","details":"$P","duration_ms":42}"#, p)).unwrap();
        let (issues, audits, nc) = (vec![issue], vec![audit], vec![p.to_string()]);
        let raw = DiagnosticReporter::render_json(&ReportInput {
            issues: &issues,
            health_score: 80,
            audit_entries: &audits,
            archived: 1,
            not_checked: &nc,
            scan_diff: Some(&diff),
            hostname: Some(REDACTED_HOSTNAME),
        });
        let red = redact_json_str(&raw, &who);
        assert!(serde_json::from_str::<Value>(&red).is_ok());
        no_leaks("scan_json", &red);
        let (ri, ra, rd) = (
            redact_slice_via_json(&issues, &who).unwrap(),
            redact_slice_via_json(&audits, &who).unwrap(),
            redact_via_json(&diff, &who).unwrap(),
        );
        let rn = vec![redact_text(p, &who)];
        let inp = ReportInput {
            issues: &ri,
            health_score: 80,
            audit_entries: &ra,
            archived: 1,
            not_checked: &rn,
            scan_diff: Some(&rd),
            hostname: Some(REDACTED_HOSTNAME),
        };
        no_leaks("scan_md", &DiagnosticReporter::render_markdown(&inp));
        no_leaks("scan_html", &DiagnosticReporter::render_html(&inp));
        no_leaks(
            "scan_ai",
            &build_ai_prompt(
                &AiPromptInput {
                    issues: &issues,
                    health_score: 80,
                    scan_diff: Some(&diff),
                    not_checked: &nc,
                    archived_count: 1,
                },
                &AiPromptContext {
                    winmedic_version: "1.1.0".into(),
                    windows_build: "Windows 11 Pro".into(),
                    architecture: "x64".into(),
                    identity: who.clone(),
                },
            ),
        );

        let mut status = j(STATUS_J, p);
        status["scan_diff"] = j(DIFF_J, p);
        check_rep!("Status", StatusReport, status, false);
        check_rep!("Show", ShowIssueReport, j(SHOW_J, p), false);
        check_rep!("Mods", ListModulesReport, j(MODS_J, p), false);
        check_rep!("Hist", HistoryReport, j(HIST_J, p), false);
        check_rep!("Err", InspectError, j(ERR_J, p), true);
        check_rep!("Fix", CliFixReport, j(FIX_J, p), false);
        check_rep!("Backups", BackupListReport, j(BACKUPS_J, p), false);
        check_rep!("Rollback", RollbackReport, j(ROLLBACK_J, p), true);
        check_rep!("Archive", ArchiveReport, j(ARCHIVE_J, p), false);
        check_rep!("IdErr", Vec<IssueIdError>, j(IDERR_J, p), true);

        // Colliding user/host/domain tokens must never corrupt protected keys or enum tags.
        for &tok in ENUM_TOKENS {
            for (role, w) in [
                ("u", id(tok, "OH", "OD", tok)),
                ("c", id("OU", tok, "OD", "OU")),
                ("d", id("OU", "OH", tok, "OU")),
            ] {
                let probe = format!("Detail mentioning {tok} token");
                for &key in PROTECTED_JSON_STRING_KEYS {
                    let mut v = json!({ key: tok, "free": probe });
                    redact_json_value(&mut v, &w);
                    assert_eq!(v[key].as_str().unwrap(), tok, "{role}={tok} {key}");
                    assert_ne!(v["free"].as_str().unwrap(), probe, "{role}={tok} {key}");
                }
                let (mut st, mut fx, mut bl) =
                    (j(STATUS_J, &probe), j(FIX_J, &probe), j(BACKUPS_J, &probe));
                for v in [&mut st, &mut fx, &mut bl] {
                    redact_json_value(v, &w);
                }
                let ps: StatusReport = serde_json::from_value(st).unwrap();
                let pf: CliFixReport = serde_json::from_value(fx).unwrap();
                let pb: BackupListReport = serde_json::from_value(bl).unwrap();
                assert_eq!(
                    ps.module_statuses[0].status,
                    ModuleStatus::Passed,
                    "{role}={tok}"
                );
                assert_ne!(ps.issues[0].title, probe, "{role}={tok}");
                assert_eq!(
                    (pf.mode, pf.results[0].repair_status, pf.refusals[0].code),
                    (
                        CliFixMode::Repair,
                        RepairStatus::Failed,
                        RefusalCode::HighRiskRequiresApproval
                    )
                );
                assert_eq!(
                    (
                        pb.backups[0].expected_sha256.as_str(),
                        pb.backups[0].integrity_status
                    ),
                    (SHA, BackupIntegrityStatus::Verified)
                );
            }
        }
    }
}
