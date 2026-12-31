//! Read-only CLI inspection commands (`--status`, `--show`, `--list-modules`, `--history`).

use crate::app::scan_state::{ScanState, ScanStateLoadError as LoadErr};
use crate::cli::output::{CliOutcome, emit_json_outcome};
pub use crate::cli::output::{OutputOptions as InspectOptions, redact_json_value, redact_text};
type Opts = InspectOptions;
use crate::engine::exit_code as ec;
use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::{ScanDiff, ScanSnapshot, ScanSnapshotStore};
use crate::modules::{self, ModuleConfig};
use crate::safety::audit::{AuditLogger, HISTORY_FILE_NAME, HistoryReadError as HistErr};
use crate::utils::{cmd::MockCommandRunner, crash_report::Identity};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{cmp::Ordering, fmt::Write as _, path::PathBuf, sync::Arc};

pub const DEFAULT_HISTORY_LIMIT: usize = 20;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootPendingStatus {
    pub pending: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub scan_diff: Option<ScanDiff>,
}

pub struct InspectEnv {
    pub scan_state_path: PathBuf,
    pub snapshot_store: ScanSnapshotStore,
    pub history_path: PathBuf,
    pub identity: Identity,
    pub check_reboot_pending: Box<dyn Fn() -> RebootPendingStatus + Send + Sync>,
    pub list_modules: Box<dyn Fn() -> Vec<ModuleInfo> + Send + Sync>,
}

impl InspectEnv {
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

pub fn registered_modules() -> Vec<ModuleInfo> {
    let r = Arc::new(MockCommandRunner::new());
    modules::get_all_modules_with_runner(&ModuleConfig::default(), r)
        .into_iter()
        .map(|m| ModuleInfo {
            id: m.id().into(),
            name: m.name().into(),
            description: m.description().into(),
        })
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn err(c: u8, tag: &str, msg: String, id: Option<&str>, o: Opts, w: &Identity) -> CliOutcome {
    let mut v = json!({"error_code": tag, "error": msg});
    if let Some(i) = id {
        v["issue_id"] = json!(i);
    }
    emit_json_outcome(c, v, o, w, true, |x| {
        format!("Error [{}]: {}", s(x, "error_code"), s(x, "error"))
    })
}

fn load_state(env: &InspectEnv, opts: Opts) -> Result<ScanState, CliOutcome> {
    ScanState::load_from_checked(&env.scan_state_path).map_err(|e| {
        let (tag, path, det) = match e {
            LoadErr::Missing { path } => ("scan_state_missing", path, "missing".into()),
            LoadErr::UnsafeOrDenied { path, detail } => {
                ("scan_state_unsafe_or_denied", path, detail)
            }
            LoadErr::Corrupt { path, detail } => ("scan_state_corrupt", path, detail),
            LoadErr::IncompatibleFormat { path, found } => {
                ("scan_state_incompatible_format", path, format!("v{found}"))
            }
            LoadErr::Io { path, detail } => ("scan_state_io_error", path, detail),
        };
        err(
            ec::INTERNAL_ERROR,
            tag,
            format!("{tag} at '{}': {det}", path.display()),
            None,
            opts,
            &env.identity,
        )
    })
}

fn label(i: &Issue) -> &'static str {
    match (
        i.nothing_to_remove.is_some(),
        i.is_fixed,
        i.is_reboot_pending,
        i.fix_error.is_some(),
        i.advice_only,
    ) {
        (true, ..) => "NOTHING_TO_REMOVE",
        (_, true, ..) => "FIXED",
        (_, _, true, ..) => "RESTART",
        (_, _, _, true, _) => "FAILED",
        (_, _, _, _, true) => "ADVICE",
        _ => "OPEN",
    }
}

fn is_rb(i: &Issue) -> bool {
    i.is_reboot_pending || (i.id == crate::modules::windows_updates::REBOOT_PENDING && !i.is_fixed)
}

fn cmp_ts(a: &str, b: &str) -> Ordering {
    let p = |x: &str| chrono::NaiveDateTime::parse_from_str(x, "%Y-%m-%d %H:%M:%S").ok();
    match (p(a), p(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

fn scan_diff(st: &ScanState, store: &ScanSnapshotStore) -> Option<ScanDiff> {
    let ok = |d: &ScanDiff| cmp_ts(&d.previous_timestamp, &d.current_timestamp).is_le();
    if let Some(d) = st.scan_diff.as_ref().filter(|d| ok(d)) {
        return Some(d.clone());
    }
    let old = store.load()?;
    let cur = ScanSnapshot::from_issues_at(&st.issues, st.health_score, &st.timestamp);
    match cmp_ts(&old.timestamp, &cur.timestamp) {
        Ordering::Less => Some(old.diff_against(&cur)),
        Ordering::Equal if old.same_scan_state(&cur) => old.previous_diff.filter(ok),
        _ => None, // Never diff backwards when headless moved snapshot ahead.
    }
}

pub fn run_status_with(opts: InspectOptions, env: &InspectEnv) -> CliOutcome {
    let st = match load_state(env, opts) {
        Ok(s) => s,
        Err(o) => return o,
    };
    let rb = (env.check_reboot_pending)();
    let diff = scan_diff(&st, &env.snapshot_store);
    let mut c = [0usize; 8];
    let pend: Vec<_> = st
        .archived_issues
        .iter()
        .chain(&st.issues)
        .filter(|i| is_rb(i))
        .map(|i| &i.id)
        .collect();
    let issues: Vec<Value> = st
        .issues
        .iter()
        .map(|i| {
            if i.is_fixed || i.nothing_to_remove.is_some() {
                c[5] += 1;
            } else if i.is_reboot_pending {
                c[6] += 1;
            } else {
                c[0] += 1;
                c[match i.severity {
                    Severity::Critical => 1,
                    Severity::Warning => 2,
                    Severity::Info => 3,
                }] += 1;
                c[4] += usize::from(i.advice_only);
                c[7] += usize::from(i.fix_error.is_some());
            }
            let status = label(i);
            json!({
                "id": i.id, "module": i.module_id, "title": i.title, "severity": i.severity,
                "risk_score": i.risk_score, "status": status, "advice_only": i.advice_only,
                "requires_reboot": i.requires_reboot, "is_reboot_pending": i.is_reboot_pending,
                "is_fixed": i.is_fixed, "fix_error": i.fix_error,
            })
        })
        .collect();
    let mods: Vec<Value> = st
        .module_statuses
        .into_iter()
        .map(|(id, n, ic, s)| json!({"id": id, "name": n, "icon": ic, "status": s}))
        .collect();
    let counts = json!({
        "total": st.issues.len(), "open": c[0], "open_critical": c[1], "open_warning": c[2],
        "open_info": c[3], "advice_only": c[4], "fixed": c[5], "reboot_pending": c[6],
        "failed": c[7], "archived": st.archived_issues.len(),
    });
    let v = json!({
        "timestamp": st.timestamp, "health_score": st.health_score,
        "scan_duration_secs": st.scan_duration_secs, "reboot_pending": rb.pending,
        "reboot_reason": rb.reason, "pending_restart_issue_ids": pend, "counts": counts,
        "issues": issues, "module_statuses": mods, "not_checked": st.not_checked, "scan_diff": diff,
    });
    emit_json_outcome(ec::OK, v, opts, &env.identity, false, render_status)
}

pub fn run_show_with(issue_id: &str, opts: Opts, env: &InspectEnv) -> CliOutcome {
    let who = &env.identity;
    let id = match crate::cli::validate_issue_id(issue_id) {
        Ok(v) => v,
        Err(e) => {
            return err(
                ec::USAGE,
                "invalid_issue_id",
                e.to_string(),
                Some(issue_id),
                opts,
                who,
            );
        }
    };
    let st = match load_state(env, opts) {
        Ok(s) => s,
        Err(o) => return o,
    };
    let hit = st
        .issues
        .into_iter()
        .map(|i| (i, false))
        .chain(st.archived_issues.into_iter().map(|i| (i, true)))
        .find(|(i, _)| i.id == id);
    let Some((issue, archived)) = hit else {
        return err(
            ec::USAGE,
            "issue_not_found",
            format!("'{id}' not found."),
            Some(id),
            opts,
            who,
        );
    };
    let ph = issue.effective_repair_phase();
    let mut v = serde_json::to_value(&issue).unwrap_or_else(|_| json!({}));
    if let Some(m) = v.as_object_mut() {
        let mid = m.remove("module_id").unwrap_or(Value::Null);
        let sel = m.remove("is_selected").unwrap_or(json!(false));
        let extra = json!({"scan_timestamp": st.timestamp, "module": mid, "default_selected": sel, "repair_phase": ph, "repair_phase_label": ph.label(), "status": label(&issue), "is_repairable": issue.is_repairable(), "archived": archived});
        if let Value::Object(x) = extra {
            m.extend(x);
        }
    }
    emit_json_outcome(ec::OK, v, opts, who, false, render_show)
}

pub fn run_list_modules_with(opts: Opts, env: &InspectEnv) -> CliOutcome {
    let mods = (env.list_modules)();
    let v = json!({"count": mods.len(), "modules": mods});
    emit_json_outcome(ec::OK, v, opts, &env.identity, false, |x| {
        let mut o = format!("Modules ({}):\n", x["count"]);
        for m in x["modules"].as_array().into_iter().flatten() {
            let _ = writeln!(o, "  - {}: {}", s(m, "id"), s(m, "name"));
        }
        o.trim_end().into()
    })
}

pub fn run_history_with(last: Option<usize>, opts: Opts, env: &InspectEnv) -> CliOutcome {
    let limit = last.unwrap_or(DEFAULT_HISTORY_LIMIT);
    let read = match AuditLogger::read_tail_from(&env.history_path, limit) {
        Ok(r) => r,
        Err(e) => {
            let (tag, d) = match e {
                HistErr::UnsafeOrDenied(d) => ("history_unsafe_or_denied", d),
                HistErr::Io(d) => ("history_io_error", d),
            };
            return err(
                ec::INTERNAL_ERROR,
                tag,
                format!("{tag}: {d}"),
                None,
                opts,
                &env.identity,
            );
        }
    };
    let v = json!({"limit": limit, "returned": read.entries.len(), "truncated": read.truncated, "history_found": read.file_present, "entries": read.entries});
    emit_json_outcome(ec::OK, v, opts, &env.identity, false, render_history)
}

fn live_reboot_pending() -> RebootPendingStatus {
    use winreg::{
        RegKey,
        enums::{HKEY_LOCAL_MACHINE as HKLM, KEY_READ},
    };
    let h = RegKey::predef(HKLM);
    let cbs = h
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            KEY_READ,
        )
        .ok()
        .map(|k| k.query_info().map_or(1, |i| i.sub_keys + i.values));
    let wu = h
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            KEY_READ,
        )
        .is_ok();
    let sig = crate::modules::windows_updates::RebootSignals {
        cbs_pending_entries: cbs,
        wu_reboot_required: wu,
        pending_file_renames: 0,
    };
    let reason = crate::modules::windows_updates::pending_reboot_reason(&sig);
    RebootPendingStatus {
        pending: reason.is_some(),
        reason,
    }
}

// `ModuleStatus::Failed(String)` serializes as `{"Failed": "..."}`; keep string fallback for legacy JSON.
fn is_failed_module_status(status: &Value) -> bool {
    status.get("Failed").is_some()
        || status
            .as_str()
            .is_some_and(|st| matches!(st.to_ascii_lowercase().as_str(), "failed" | "error"))
}

fn render_status(v: &Value) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Last scan: {}", s(v, "timestamp"));
    let _ = writeln!(o, "Health score: {}/100", v["health_score"]);
    if let Some(secs) = v["scan_duration_secs"].as_u64() {
        let _ = writeln!(o, "Scan duration: {secs}s");
    }
    if v["reboot_pending"] == true {
        let reason = s(v, "reboot_reason");
        if reason.is_empty() {
            let _ = writeln!(o, "Reboot pending: yes");
        } else {
            let _ = writeln!(o, "Reboot pending: yes ({reason})");
        }
    } else {
        let _ = writeln!(o, "Reboot pending: no");
    }
    let c = &v["counts"];
    let _ = writeln!(
        o,
        "Issues: {} open ({} critical, {} warning, {} info; {} advice-only, {} failed), {} fixed, {} waiting for restart, {} archived",
        c["open"],
        c["open_critical"],
        c["open_warning"],
        c["open_info"],
        c["advice_only"],
        c["failed"],
        c["fixed"],
        c["reboot_pending"],
        c["archived"]
    );
    let pend: Vec<&str> = v["pending_restart_issue_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !pend.is_empty() {
        let _ = writeln!(o, "Restart-pending findings: {}", pend.join(", "));
    }
    if let Some(diff_val) = v.get("scan_diff").filter(|d| !d.is_null())
        && let Ok(diff) = serde_json::from_value::<ScanDiff>(diff_val.clone())
    {
        let _ = writeln!(o, "Diff: {}", diff.summary_line());
    }
    let failed_mods: Vec<String> = v["module_statuses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| is_failed_module_status(&m["status"]))
        .map(|m| {
            let id = s(m, "id");
            let name = s(m, "name");
            if name.is_empty() {
                id.to_string()
            } else {
                format!("{name} ({id})")
            }
        })
        .collect();
    if !failed_mods.is_empty() {
        let _ = writeln!(o, "Failed modules: {}", failed_mods.join(", "));
    }
    if let Some(notes) = v["not_checked"].as_array().filter(|a| !a.is_empty()) {
        o.push_str("\nIncomplete checks:\n");
        for n in notes {
            if let Some(text) = n.as_str() {
                let _ = writeln!(o, "  - {text}");
            } else {
                let _ = writeln!(o, "  - [{}] {}", s(n, "module_id"), s(n, "note"));
            }
        }
    }
    for i in v["issues"].as_array().into_iter().flatten() {
        let (sv, st, tt, id) = (s(i, "severity"), s(i, "status"), s(i, "title"), s(i, "id"));
        let _ = writeln!(o, "  [{sv}] [{st}] {tt} ({id})");
    }
    o.trim_end().into()
}

fn render_show(v: &Value) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Issue: {} ({})", s(v, "id"), s(v, "status"));
    let _ = writeln!(o, "Title: {}", s(v, "title"));
    let _ = writeln!(o, "Module: {}", s(v, "module"));
    let _ = writeln!(o, "Category: {}", s(v, "category"));
    let _ = writeln!(o, "Severity: {}", s(v, "severity"));
    let _ = writeln!(o, "Risk: {}", s(v, "risk_score"));
    let _ = writeln!(o, "Repair phase: {}", s(v, "repair_phase_label"));
    let _ = writeln!(
        o,
        "Requires reboot: {} | Reboot pending: {} | Advice only: {} | Fixed: {} | Archived: {}",
        v["requires_reboot"] == true,
        v["is_reboot_pending"] == true,
        v["advice_only"] == true,
        v["is_fixed"] == true,
        v["archived"] == true
    );
    let nothing = s(v, "nothing_to_remove");
    if !nothing.is_empty() {
        let _ = writeln!(o, "Nothing to remove: {nothing}");
    }
    let fix_err = s(v, "fix_error");
    if !fix_err.is_empty() {
        let _ = writeln!(o, "Fix error: {fix_err}");
    }
    for (k, heading) in [
        ("description", "Description"),
        ("technical_details", "Technical details"),
        ("recommended_fix", "Recommended fix"),
    ] {
        let t = s(v, k);
        if !t.is_empty() {
            let _ = write!(o, "\n{heading}:\n{t}\n");
        }
    }
    if let Some(steps) = v["fix_steps"].as_array().filter(|a| !a.is_empty()) {
        o.push_str("\nFix steps:\n");
        for (idx, step) in steps.iter().filter_map(Value::as_str).enumerate() {
            let _ = writeln!(o, "  {}. {step}", idx + 1);
        }
    }
    o.trim_end().into()
}

fn render_history(v: &Value) -> String {
    if v["history_found"] != true {
        return "No history log found.".into();
    }
    let Some(es) = v["entries"].as_array().filter(|a| !a.is_empty()) else {
        return "History log has no matching entries.".into();
    };
    let suffix = if v["truncated"] == true {
        " (truncated)"
    } else {
        ""
    };
    let mut o = format!("History entries ({}){suffix}:\n", v["returned"]);
    for e in es {
        let took = e["duration_ms"]
            .as_u64()
            .map(|ms| format!(" ({ms}ms)"))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "[{}] [{}] [{}] {} -> {}{took}",
            s(e, "timestamp"),
            s(e, "action_type"),
            s(e, "module_id"),
            s(e, "title"),
            s(e, "status")
        );
        let details = s(e, "details");
        if !details.is_empty() {
            let _ = writeln!(o, "  {details}");
        }
    }
    o.trim_end().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::scan_state::MAX_SCAN_STATE_BYTES as MAX_B;
    use crate::engine::issue::RiskScore;
    use crate::modules::ModuleStatus;
    use crate::utils::test_tmp::TempDir;
    use std::{collections::HashSet, io::Write as _};
    const fn op(json: bool, redact: bool) -> InspectOptions {
        InspectOptions { json, redact }
    }
    fn env_in(d: &TempDir, p: bool) -> InspectEnv {
        let prof = r"C:\Users\AliceDev".into();
        let id = Identity {
            profile: prof,
            user: "AliceDev".into(),
            computer: "WS-99".into(),
            domain: "CORP".into(),
        };
        let rb = RebootPendingStatus {
            pending: p,
            reason: p.then(|| "AliceDev".into()),
        };
        let snapshot_store = ScanSnapshotStore::at_path(d.join("snap.json"));
        let (scan_state_path, history_path) = (d.join("last_scan.json"), d.join(HISTORY_FILE_NAME));
        InspectEnv {
            scan_state_path,
            snapshot_store,
            history_path,
            identity: id,
            check_reboot_pending: Box::new(move || rb.clone()),
            list_modules: Box::new(registered_modules),
        }
    }
    fn iss(id: &str, m: &str, sv: Severity) -> Issue {
        let (t, rs) = (format!("{id} AliceDev"), RiskScore::Low);
        Issue::new(id, m, t, "D", sv, rs, "d", "DETAIL_40", "r", vec![])
    }
    fn jv(o: &CliOutcome) -> Value {
        serde_json::from_str(o.stdout.as_deref().unwrap()).unwrap()
    }
    fn ec_of(o: &CliOutcome) -> String {
        jv(o)["error_code"].as_str().unwrap().into()
    }
    #[test]
    fn inspect_contracts_errors_diff_and_junctions() {
        let dir = TempDir::new("ci_all");
        let env = env_in(&dir, true);
        let (j, jr, t) = (op(true, false), op(true, true), op(false, false));
        let (sp, sn) = (&env.scan_state_path, &env.snapshot_store);
        let w = |id| iss(id, "n", Severity::Warning);
        let crit = iss("n1", "network", Severity::Critical);
        let mut wt = iss("p1", "page_file", Severity::Warning);
        wt.is_reboot_pending = true;
        let arch = iss("a1", "storage", Severity::Warning).with_advice_only();
        let old = ScanSnapshot::from_issues_at(&[w("old")], 55, "2026-12-18 10:00:00");
        sn.save(&old).unwrap();
        let mstats = vec![
            (
                "network".into(),
                "Network".into(),
                String::new(),
                ModuleStatus::Passed,
            ),
            (
                "devices".into(),
                "Devices".into(),
                String::new(),
                ModuleStatus::Warning(1),
            ),
            (
                "storage".into(),
                "Storage".into(),
                String::new(),
                ModuleStatus::Failed("access denied".into()),
            ),
        ];
        let st0 = ScanState::new(70, vec![crit, wt], mstats, Some(12)).with_archived(vec![arch]);
        st0.save_to(sp).unwrap();
        let sv = jv(&run_status_with(jr, &env));
        let rd = sv["scan_diff"]["resolved"][0]["id"] == "old";
        assert!(sv["health_score"] == 70 && sv["counts"]["open"] == 1 && rd);
        let st_txt = run_status_with(t, &env);
        assert!(
            st_txt.exit_code == 0
                && st_txt
                    .stdout
                    .as_deref()
                    .unwrap()
                    .lines()
                    .any(|l| l == "Failed modules: Storage (storage)")
        );
        for (raw, exp) in [
            (json!({"Failed": "denied"}), true),
            (json!("failed"), true),
            (json!("Error"), true),
            (json!("Passed"), false),
            (json!({"Warning": 1}), false),
        ] {
            assert_eq!(is_failed_module_status(&raw), exp);
        }
        let sh = jv(&run_show_with("n1", jr, &env));
        let no_id = !sh["title"].as_str().unwrap().contains("AliceDev");
        assert!(sh["technical_details"] == "DETAIL_40" && no_id);
        assert_eq!(jv(&run_show_with("a1", j, &env))["archived"], true);
        let [inv, nf] = ["invalid_issue_id", "issue_not_found"];
        for (bad, tag) in [("", inv), ("../x", inv), ("m", nf)] {
            let (jo, to) = (run_show_with(bad, j, &env), run_show_with(bad, t, &env));
            let ok = jo.exit_code == 8 && ec_of(&jo) == tag && to.exit_code == 8;
            assert!(ok && to.stderr.is_some());
        }
        let mods = jv(&run_list_modules_with(j, &env));
        let arr = mods["modules"].as_array().unwrap();
        let uniq: HashSet<_> = arr.iter().filter_map(|m| m["id"].as_str()).collect();
        assert!(!arr.is_empty() && uniq.len() == arr.len());
        let mut raw = Vec::new();
        for n in 0..22 {
            let sep = if n == 10 { ' ' } else { '\n' };
            let _ = write!(
                raw,
                r#"{{"timestamp":"2026-12-18 10:00:00","action_type":"FIX","module_id":"n","title":"e{n}","status":"OK","details":"AliceDev"}}{sep}"#
            );
        }
        raw.extend_from_slice(b"{\"torn\xC3\n");
        std::fs::write(&env.history_path, raw).unwrap();
        let hcases = [
            (None, 20, true),
            (Some(5), 5, true),
            (Some(0), 0, true),
            (Some(50), 22, false),
        ];
        for (last, ret, tr) in hcases {
            let h = run_history_with(last, jr, &env);
            let hv = jv(&h);
            let ok = h.exit_code == 0 && hv["returned"] == ret && hv["truncated"] == tr;
            assert!(ok && !h.stdout.unwrap().contains("AliceDev"));
        }
        let ht = run_history_with(Some(2), t, &env);
        let htext = ht.stdout.as_deref().unwrap();
        assert!(
            ht.exit_code == 0
                && htext.contains("[2026-12-18 10:00:00] [FIX] [n] e21 -> OK")
                && !htext.contains("[]")
        );
        let over = vec![b' '; MAX_B as usize + 16];
        let v99 =
            br#"{"format":99,"timestamp":"t","health_score":1,"issues":[],"module_statuses":[]}"#;
        let bads = [
            (None, "scan_state_missing"),
            (Some(&b"{x"[..]), "scan_state_corrupt"),
            (Some(&v99[..]), "scan_state_incompatible_format"),
            (Some(over.as_slice()), "scan_state_corrupt"),
        ];
        for (d, tag) in bads {
            let _ = d.map_or_else(|| std::fs::remove_file(sp), |b| std::fs::write(sp, b));
            let o = run_show_with("x", j, &env);
            assert!(
                run_status_with(j, &env).exit_code == 5 && o.exit_code == 5 && ec_of(&o) == tag
            );
        }
        let (t1, t2) = ("2026-12-20 09:00:00", "2026-12-20 10:00:00");
        let (a, b) = (w("a"), w("b"));
        let s1 = ScanSnapshot::from_issues_at(std::slice::from_ref(&a), 60, t1);
        let s2 = ScanSnapshot::from_issues_at(std::slice::from_ref(&b), 80, t2);
        let d12 = s1.diff_against(&s2);
        let mk = |ts: &str, v| {
            let mut x = ScanState::new(80, v, vec![], Some(1));
            x.timestamp = ts.into();
            x
        };
        let dcases = [
            (mk(t1, vec![a.clone()]), s1.clone(), None),
            (mk(t1, vec![a]), s2, None),
            (mk(t2, vec![b]), s1, Some(d12)),
        ];
        for (st, snv, exp) in dcases {
            st.save_to(sp).unwrap();
            sn.save(&snv).unwrap();
            let r: StatusReport =
                serde_json::from_str(run_status_with(j, &env).stdout.as_deref().unwrap()).unwrap();
            assert_eq!(r.scan_diff, exp);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let (tgt, lnk) = (dir.create_dir("t"), dir.join("l"));
            ScanState::new(90, vec![], vec![], Some(1))
                .save_to(&tgt.join("last_scan.json"))
                .unwrap();
            std::fs::write(tgt.join(HISTORY_FILE_NAME), "{}\n").unwrap();
            let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
            let mut cm = std::process::Command::new(cmd);
            cm.args(["/c", "mklink", "/J"])
                .arg(&lnk)
                .arg(&tgt)
                .creation_flags(0x0800_0000);
            assert!(cm.output().unwrap().status.success());
            let (scan_state_path, history_path) =
                (lnk.join("last_scan.json"), lnk.join(HISTORY_FILE_NAME));
            let jenv = InspectEnv {
                scan_state_path,
                history_path,
                ..env_in(&dir, false)
            };
            let (se, he) = (
                ec_of(&run_status_with(j, &jenv)),
                ec_of(&run_history_with(Some(5), j, &jenv)),
            );
            assert_eq!(
                (se.as_str(), he.as_str()),
                ("scan_state_unsafe_or_denied", "history_unsafe_or_denied")
            );
            let _ = std::fs::remove_dir(&lnk);
        }
    }
}
