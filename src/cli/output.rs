//! Shared CLI output options, unified outcome emission, and enum-safe redaction.

use crate::engine::exit_code;
use crate::utils::crash_report::Identity;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::io::Write;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutputOptions {
    pub json: bool,
    pub redact: bool,
}

/// Unified stdout/stderr/exit-code outcome; `--json` payloads always go to `stdout`.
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
    pub fn is_error(&self) -> bool {
        self.exit_code != exit_code::OK
    }
    pub fn emit(&self) -> u8 {
        self.emit_to(&mut std::io::stdout(), &mut std::io::stderr())
    }
    pub fn emit_to(&self, stdout: &mut impl Write, stderr: &mut impl Write) -> u8 {
        if let Some(ref s) = self.stdout
            && !s.is_empty()
        {
            let _ = writeln!(stdout, "{s}");
        }
        if let Some(ref s) = self.stderr
            && !s.is_empty()
        {
            let _ = writeln!(stderr, "{s}");
        }
        self.exit_code
    }
}

/// Direct string keys holding enum tags, status/error codes, or SHA-256 digests.
const PROTECTED_KEYS: &str = "severity risk_score benefit pace repair_phase mode code \
repair_status status action action_type kind integrity_status error_code expected_sha256 \
actual_sha256";

pub fn redact_text(text: &str, identity: &Identity) -> String {
    identity.scrub_for_sharing(text)
}

pub fn redact_str<'a>(text: &'a str, redact: bool, identity: &Identity) -> Cow<'a, str> {
    if redact {
        Cow::Owned(redact_text(text, identity))
    } else {
        Cow::Borrowed(text)
    }
}

/// Recursively scrub free-text JSON strings while keeping keys and protected tokens intact.
pub fn redact_json_value(value: &mut serde_json::Value, identity: &Identity) {
    match value {
        serde_json::Value::String(s) => *s = redact_text(s, identity),
        serde_json::Value::Array(items) => items
            .iter_mut()
            .for_each(|i| redact_json_value(i, identity)),
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if PROTECTED_KEYS.split(' ').any(|p| p == k) && v.is_string() {
                    continue;
                }
                redact_json_value(v, identity);
            }
        }
        _ => {}
    }
}

pub fn redact_json_str(json: &str, identity: &Identity) -> String {
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(mut v) => {
            redact_json_value(&mut v, identity);
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| redact_text(json, identity))
        }
        Err(_) => redact_text(json, identity),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactionError {
    Serialize(String),
    Deserialize(String),
}

impl std::fmt::Display for RedactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize(e) => write!(f, "redaction serialization failed: {e}"),
            Self::Deserialize(e) => write!(f, "redaction deserialization failed: {e}"),
        }
    }
}

impl std::error::Error for RedactionError {}

pub fn redact_value_into<S: Serialize + ?Sized, D: DeserializeOwned>(
    value: &S,
    identity: &Identity,
) -> Result<D, RedactionError> {
    let mut json =
        serde_json::to_value(value).map_err(|e| RedactionError::Serialize(e.to_string()))?;
    redact_json_value(&mut json, identity);
    serde_json::from_value(json).map_err(|e| RedactionError::Deserialize(e.to_string()))
}

pub fn redact_via_json<T: Serialize + DeserializeOwned>(
    value: &T,
    identity: &Identity,
) -> Result<T, RedactionError> {
    redact_value_into(value, identity)
}

pub fn redact_slice_via_json<T: Serialize + DeserializeOwned>(
    items: &[T],
    identity: &Identity,
) -> Result<Vec<T>, RedactionError> {
    redact_value_into(items, identity)
}

/// Central output path: enum-safely redacts `value` once, then emits pretty JSON or rendered text.
pub fn emit_json_outcome(
    code: u8,
    mut value: serde_json::Value,
    options: OutputOptions,
    identity: &Identity,
    text_is_error: bool,
    render_text: impl FnOnce(&serde_json::Value) -> String,
) -> CliOutcome {
    if options.redact {
        redact_json_value(&mut value, identity);
    }
    if options.json {
        let json = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into());
        return CliOutcome::stdout(code, json);
    }
    let text = render_text(&value);
    if text_is_error {
        CliOutcome::stderr(code, text)
    } else {
        CliOutcome::stdout(code, text)
    }
}

/// Serialize `value` and emit via [`emit_json_outcome`], failing closed on serialization errors.
pub fn emit_serializable_outcome<T: Serialize>(
    code: u8,
    value: &T,
    options: OutputOptions,
    identity: &Identity,
    text_is_error: bool,
    render_text: impl FnOnce(&serde_json::Value) -> String,
) -> CliOutcome {
    let json = serde_json::to_value(value)
        .unwrap_or_else(|e| serde_json::json!({ "status": "error", "error_code": "serialization_error", "message": e.to_string() }));
    emit_json_outcome(code, json, options, identity, text_is_error, render_text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::command::IssueIdError;
    use crate::cli_inspect::StatusReport;
    use crate::engine::ai_prompt::{AiPromptContext, AiPromptInput, build_ai_prompt};
    use crate::engine::issue::Issue;
    use crate::engine::reporter::{DiagnosticReporter, REDACTED_HOSTNAME, ReportInput};
    use crate::engine::scan_diff::ScanDiff;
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
    const ENUM_TOKENS: &str = "Critical Warning Info Low Medium High Updates SystemFiles Internet \
Devices OpenGl WindowsParts Recovery Disk Clock Leftovers Memory FreshStart Quick Minutes Long \
NetworkAndTime PoliciesAndServices StorageAndCleanup ComponentStore RebootAndRemaining Idle \
Scanning Passed Failed dry_run repair refused invalid_fix_id unknown_issue advice_only \
high_risk_requires_approval already_fixed reboot_pending cancelled fixed nothing_to_remove \
failed skipped_vss_missing registry folder_permissions absent_registry_key verified \
sha256_mismatch file_missing content_invalid unreadable archive unarchive empty empty_segment \
invalid";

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
        let none = CliOutcome {
            exit_code: 0,
            stdout: None,
            stderr: None,
        };
        for (o, c, eo, ee, e) in [
            (CliOutcome::stdout(0, "ok"), 0, "ok\n", "", false),
            (CliOutcome::stderr(8, "e"), 8, "", "e\n", true),
            (CliOutcome::both(5, "s", "d"), 5, "s\n", "d\n", true),
            (none, 0, "", "", false),
            (CliOutcome::both(1, "", ""), 1, "", "", true),
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                (o.emit_to(&mut out, &mut err), o.is_error(), out, err),
                (c, e, eo.into(), ee.into())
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
                Err(serde::ser::Error::custom("x"))
            }
        }
        impl<'de> Deserialize<'de> for FailSer {
            fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
                Ok(Self)
            }
        }
        let who = id("alpha_variant", "H", "D", "alpha_variant");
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
        let who = id("CANARYUSER", "CANARYHOST", "CANARYDOM", "CANARYPATH");
        let p = r"CANARYHOST CANARYDOM\CANARYUSER C:\Users\CANARYPATH\leak.log";
        let clean = |s: &str, t: &str| {
            let l = t.to_lowercase();
            for k in ["canaryhost", "canaryuser", "canarypath", "canarydom"] {
                assert!(!l.contains(k), "{s}:{k}");
            }
        };
        let (jo, tx) = (
            OutputOptions {
                json: true,
                redact: true,
            },
            OutputOptions {
                json: false,
                redact: true,
            },
        );
        let issue: Issue = serde_json::from_value(j(ISSUE_J, p)).unwrap();
        let diff: ScanDiff = serde_json::from_value(j(DIFF_J, p)).unwrap();
        let audit: AuditEntry = serde_json::from_value(j(r#"{"timestamp":"$P","action_type":"FIX","module_id":"$P","title":"$P","status":"SUCCESS","details":"$P","duration_ms":42}"#, p)).unwrap();
        let (iss_s, aud_s, nc) = (vec![issue], vec![audit], vec![p.into()]);
        let raw = DiagnosticReporter::render_json(&ReportInput {
            issues: &iss_s,
            health_score: 80,
            audit_entries: &aud_s,
            archived: 1,
            not_checked: &nc,
            scan_diff: Some(&diff),
            hostname: Some(REDACTED_HOSTNAME),
        });
        clean("scan_json", &redact_json_str(&raw, &who));
        let (ri, ra, rd) = (
            redact_slice_via_json(&iss_s, &who).unwrap(),
            redact_slice_via_json(&aud_s, &who).unwrap(),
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
        clean("scan_md", &DiagnosticReporter::render_markdown(&inp));
        clean("scan_html", &DiagnosticReporter::render_html(&inp));
        let ai_ctx = AiPromptContext {
            winmedic_version: "1".into(),
            windows_build: "W11".into(),
            architecture: "x64".into(),
            identity: who.clone(),
        };
        let ai_in = AiPromptInput {
            issues: &iss_s,
            health_score: 80,
            scan_diff: Some(&diff),
            not_checked: &nc,
            archived_count: 1,
        };
        clean("scan_ai", &build_ai_prompt(&ai_in, &ai_ctx));

        let mut st_v = j(STATUS_J, p);
        st_v["scan_diff"] = j(DIFF_J, p);
        let _: StatusReport = serde_json::from_value(st_v.clone()).unwrap();
        let _: Vec<IssueIdError> = serde_json::from_value(j(IDERR_J, p)).unwrap();
        for (lbl, tpl, err) in [
            ("st", STATUS_J, false),
            ("sh", SHOW_J, false),
            ("m", MODS_J, false),
            ("h", HIST_J, false),
            ("e", ERR_J, true),
            ("fx", FIX_J, false),
            ("bk", BACKUPS_J, false),
            ("rb", ROLLBACK_J, true),
            ("ar", ARCHIVE_J, false),
            ("ie", IDERR_J, true),
        ] {
            let v = if lbl == "st" { st_v.clone() } else { j(tpl, p) };
            clean(
                lbl,
                &emit_json_outcome(0, v.clone(), jo, &who, err, |x| x.to_string())
                    .stdout
                    .unwrap(),
            );
            let o = emit_json_outcome(0, v, tx, &who, err, |x| x.to_string());
            for s in [o.stdout, o.stderr].into_iter().flatten() {
                clean(lbl, &s);
            }
        }
        // Colliding identity tokens must never corrupt protected keys, enum tags, or SHA-256 digests.
        for tok in ENUM_TOKENS.split_whitespace() {
            for w in [
                id(tok, "OH", "OD", tok),
                id("OU", tok, "OD", "OU"),
                id("OU", "OH", tok, "OU"),
            ] {
                let probe = format!("Detail {tok} token");
                for key in PROTECTED_KEYS.split(' ') {
                    let mut v = json!({ key: tok, "free": probe });
                    redact_json_value(&mut v, &w);
                    assert_eq!(v[key].as_str(), Some(tok), "{tok}:{key}");
                    assert_ne!(v["free"].as_str(), Some(probe.as_str()), "{tok}:{key}");
                }
                let (mut st, mut fx, mut bl) =
                    (j(STATUS_J, &probe), j(FIX_J, &probe), j(BACKUPS_J, &probe));
                for v in [&mut st, &mut fx, &mut bl] {
                    redact_json_value(v, &w);
                }
                assert_eq!(st["module_statuses"][0]["status"], "Passed");
                assert_ne!(st["issues"][0]["title"], probe);
                assert_eq!(
                    (
                        fx["mode"].as_str(),
                        fx["results"][0]["repair_status"].as_str(),
                        fx["refusals"][0]["code"].as_str()
                    ),
                    (
                        Some("repair"),
                        Some("failed"),
                        Some("high_risk_requires_approval")
                    )
                );
                assert_eq!(
                    (
                        bl["backups"][0]["expected_sha256"].as_str(),
                        bl["backups"][0]["integrity_status"].as_str()
                    ),
                    (Some(SHA), Some("verified"))
                );
            }
        }
    }
}
