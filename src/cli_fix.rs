//! Targeted single- and multi-ID headless repair execution (`--fix`).
//! Never writes `last_scan.json` or `last_scan_snapshot.json`.

use crate::cli::output::{CliOutcome, emit_json_outcome};
pub use crate::cli::{
    IssueIdError as FixIdError, MAX_ISSUE_ID_LEN as MAX_FIX_ID_LEN,
    TargetedFixCommand as CliFixOptions, parse_issue_id_list as parse_fix_ids,
};
use crate::config::AppConfig;
use crate::engine::exit_code as ec;
use crate::engine::issue::{Issue, RepairPhase, RiskScore};
use crate::engine::runner::{
    DiagnosticEngine, IssueRepairDisposition as Disp, RepairEvent, RepairOptions, RepairRunOutcome,
    ScanEvent,
};
use crate::modules::DiagnosticModule;
use crate::utils::crash_report::Identity;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    sync::Arc,
};
use tokio::sync::mpsc::channel;
use tokio_util::sync::CancellationToken;

const HIVES: &str = r"HKEY_LOCAL_MACHINE\|HKEY_CURRENT_USER\|HKEY_CLASSES_ROOT\|HKEY_USERS\|HKEY_CURRENT_CONFIG\|HKLM\|HKCU\|HKCR\|HKU\|HKCC\";

pub struct CliFixEnv {
    pub config: AppConfig,
    pub engine: Arc<DiagnosticEngine>,
    pub cancel: CancellationToken,
    pub initial_issues: Option<Vec<Issue>>,
    pub identity: Identity,
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn strip_ci<'a>(text: &'a str, p: &str) -> Option<&'a str> {
    (text.len() >= p.len() && text.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes()))
        .then(|| &text[p.len()..])
}

pub async fn run_targeted_fix_with(opts: &CliFixOptions, env: &CliFixEnv) -> CliOutcome {
    let who = &env.identity;
    let ev =
        || json!({"requested": false, "success": null, "missing_aborted": false, "message": null});
    let mk = |mode: &str,
              code: u8,
              ids: &[String],
              vss: Value,
              plan: Vec<Value>,
              res: Vec<Value>,
              refs: Vec<Value>,
              fm: Vec<Value>,
              ver: Vec<String>| {
        let v = json!({
            "mode": mode, "requested_ids": ids, "dry_run": opts.dry_run,
            "verify_requested": opts.verify, "verified_modules": ver, "vss": vss,
            "plan": plan, "results": res, "refusals": refs, "failed_modules": fm,
            "redacted": opts.output.redact, "exit_code": code,
        });
        emit_json_outcome(code, v, opts.output, who, mode == "refused", render_text)
    };
    let refuse = |code: u8, ids: &[String], refs: Vec<Value>, fm: Vec<Value>| {
        mk("refused", code, ids, ev(), vec![], vec![], refs, fm, vec![])
    };
    let rj = |c: &str, r: String| vec![json!({"issue_id": "", "code": c, "reason": r})];
    let ids = match parse_fix_ids(&opts.raw_fix_ids) {
        Ok(v) => v,
        Err(e) => return refuse(ec::USAGE, &[], rj("invalid_fix_id", e.to_string()), vec![]),
    };
    if env.cancel.is_cancelled() {
        return refuse(
            ec::CANCELLED,
            &ids,
            rj("cancelled", "Run cancelled.".into()),
            vec![],
        );
    }
    let (found, mut fm, scan_can) = match env.initial_issues {
        Some(ref list) => (list.clone(), Vec::new(), false),
        None => scan_mods(&env.engine, env.engine.modules(), &env.cancel).await,
    };
    if scan_can {
        return refuse(
            ec::CANCELLED,
            &ids,
            rj("cancelled", "Run cancelled.".into()),
            vec![],
        );
    }
    let (mut sel, refs) = preflight(&ids, &found, opts);
    if !refs.is_empty() {
        return refuse(ec::USAGE, &ids, refs, fm);
    }
    sel.sort_by_key(|i| (i.effective_repair_phase(), RepairPhase::intra_phase_rank(i)));
    sel.iter_mut().for_each(|i| i.is_selected = true);

    if opts.dry_run {
        let plan = sel
            .iter()
            .map(|i| dry_item(i, env.config.auto_backup_registry))
            .collect();
        let sim = RepairOptions {
            create_vss: false,
            dry_run: true,
            verbose_logging: env.config.verbose_logging,
        };
        let _ = run_rep(&env.engine, &mut sel, sim, &env.cancel).await;
        return mk(
            "dry_run",
            ec::OK,
            &ids,
            ev(),
            plan,
            vec![],
            vec![],
            fm,
            vec![],
        );
    }

    let ropts = RepairOptions {
        create_vss: !opts.no_vss && env.config.create_vss_before_repair,
        dry_run: false,
        verbose_logging: env.config.verbose_logging,
    };
    let out = run_rep(&env.engine, &mut sel, ropts, &env.cancel).await;
    let mut results = build_res(&sel, &out);
    let vss = json!({"requested": out.vss.requested, "success": out.vss.success, "missing_aborted": out.vss.missing_aborted, "message": out.vss.message});
    let (ver, vinc, vcan) = if opts.verify && !out.is_cancelled() && !out.vss.missing_aborted {
        verify(&env.engine, &mut results, &mut fm, &env.cancel).await
    } else {
        (Vec::new(), false, false)
    };
    let bad = out.vss.missing_aborted
        || results.iter().any(|r| {
            matches!(
                r["repair_status"].as_str(),
                Some("failed" | "skipped_vss_missing")
            ) || r["verified_resolved"] == json!(false)
        });
    let code = if out.is_cancelled() || vcan {
        ec::CANCELLED
    } else if bad {
        ec::FIX_FAILED
    } else if vinc {
        ec::INCOMPLETE
    } else {
        ec::OK
    };
    mk("repair", code, &ids, vss, vec![], results, vec![], fm, ver)
}

async fn run_rep(
    eng: &DiagnosticEngine,
    issues: &mut [Issue],
    o: RepairOptions,
    can: &CancellationToken,
) -> RepairRunOutcome {
    let (tx, mut rx) = channel::<RepairEvent>(100);
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let out = eng.run_repairs(issues, o, tx, can.clone()).await;
    let _ = drain.await;
    out
}

fn preflight(req: &[String], found: &[Issue], opts: &CliFixOptions) -> (Vec<Issue>, Vec<Value>) {
    let (mut sel, mut refs) = (Vec::new(), Vec::new());
    for id in req {
        let Some(i) = found.iter().find(|c| c.id.eq_ignore_ascii_case(id)) else {
            refs.push(json!({"issue_id": id, "code": "unknown_issue", "reason": "Not found."}));
            continue;
        };
        let rej = if i.advice_only {
            Some(("advice_only", "Advice-only."))
        } else if i.is_fixed {
            Some(("already_fixed", "Already fixed."))
        } else if i.is_reboot_pending {
            Some(("reboot_pending", "Reboot pending."))
        } else if !opts.dry_run && i.risk_score == RiskScore::High && !opts.allow_high_risk {
            Some(("high_risk_requires_approval", "Requires --allow-high-risk."))
        } else {
            None
        };
        match rej {
            Some((c, m)) => refs.push(json!({"issue_id": i.id, "code": c, "reason": m, "risk_score": i.risk_score, "advice_only": i.advice_only})),
            None => sel.push(i.clone()),
        }
    }
    (sel, refs)
}

fn dry_item(i: &Issue, auto_bak: bool) -> Value {
    let ph = i.effective_repair_phase();
    let reg = reg_keys(i);
    let (mut bak, mut seen) = (Vec::new(), HashSet::new());
    let mut push = |t: &str| {
        let x = t.trim().trim_end_matches(['.', ',', ';', ')']);
        if !x.is_empty() && seen.insert(x.to_ascii_lowercase()) {
            bak.push(x.to_string());
        }
    };
    for st in &i.fix_steps {
        if let Some(raw) = [
            "Back up registry key ",
            "Backup registry key ",
            "Back up ",
            "Backup ",
        ]
        .iter()
        .find_map(|p| strip_ci(st.trim(), p))
        {
            let cut = [" before ", " and ", " to "]
                .iter()
                .filter_map(|sp| raw.find(sp))
                .min()
                .unwrap_or(raw.len());
            push(&raw[..cut]);
        }
    }
    if auto_bak {
        reg.iter().for_each(|k| push(k));
    }
    json!({
        "issue_id": i.id, "module_id": i.module_id, "title": i.title, "risk_score": i.risk_score,
        "repair_phase": ph, "repair_phase_label": ph.label(), "requires_reboot": i.requires_reboot,
        "requires_allow_high_risk": i.risk_score == RiskScore::High, "deletes_files": i.deletes_files,
        "recommended_fix": i.recommended_fix, "fix_steps": i.fix_steps, "registry_keys": reg, "backup_targets": bak,
    })
}

fn reg_keys(i: &Issue) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let src = i
        .fix_steps
        .iter()
        .map(String::as_str)
        .chain([i.recommended_fix.as_str(), i.technical_details.as_str()]);
    for line in src.flat_map(str::lines) {
        let mut p = 0;
        while p < line.len() {
            let ok = p == 0
                || (!line.as_bytes()[p - 1].is_ascii_alphanumeric()
                    && line.as_bytes()[p - 1] != b'_');
            let Some(pl) = ok
                .then(|| {
                    HIVES
                        .split('|')
                        .find_map(|h| strip_ci(&line[p..], h).map(|_| h.len()))
                })
                .flatten()
            else {
                p += line[p..].chars().next().map_or(1, char::len_utf8);
                continue;
            };
            let tail = &line[p + pl..];
            let end = tail
                .bytes()
                .enumerate()
                .find_map(|(n, c)| {
                    let stop = matches!(
                        c,
                        b';' | b',' | b')' | b']' | b'"' | b'\'' | b'=' | b'\t' | b'\r' | b'\n'
                    );
                    let tok = c == b' '
                        && [
                            " /", " =", " (", " -", " before ", " and ", " to ", " into ",
                        ]
                        .iter()
                        .any(|t| strip_ci(&tail[n..], t).is_some());
                    (stop || tok).then_some(n)
                })
                .unwrap_or(tail.len());
            let k = line[p..p + pl + end].trim_end_matches(|c: char| {
                c.is_whitespace() || matches!(c, '.' | ',' | ';' | ')' | ']' | '\\' | '"' | '\'')
            });
            if k.len() > pl && seen.insert(k.to_ascii_lowercase()) {
                out.push(k.into());
            }
            p += pl + end.max(1);
        }
    }
    out
}

async fn scan_mods(
    eng: &Arc<DiagnosticEngine>,
    mods: &[Arc<dyn DiagnosticModule>],
    can: &CancellationToken,
) -> (Vec<Issue>, Vec<Value>, bool) {
    let (tx, mut rx) = channel::<ScanEvent>(100);
    let col = tokio::spawn(async move {
        let (mut fm, mut c) = (Vec::new(), false);
        while let Some(e) = rx.recv().await {
            match e {
                ScanEvent::ModuleFailed { module_id, error } => {
                    fm.push(json!({"module_id": module_id, "error": error}))
                }
                ScanEvent::ScanCancelled { .. } => c = true,
                _ => {}
            }
        }
        (fm, c)
    });
    let iss = eng.run_scan_modules(mods, tx, can.clone()).await;
    let (fm, c) = col.await.unwrap_or_default();
    (iss, fm, c)
}

fn build_res(sel: &[Issue], out: &RepairRunOutcome) -> Vec<Value> {
    let map: HashMap<&str, &Issue> = sel.iter().map(|i| (i.id.as_str(), i)).collect();
    out.issues.iter().filter_map(|it| {
        let i = map.get(it.issue_id.as_str())?;
        let (st, msg, reb) = match &it.disposition {
            Disp::Fixed { message } | Disp::Simulated { message } => ("fixed", message, false),
            Disp::NothingToRemove { reason } => ("nothing_to_remove", reason, false),
            Disp::RebootPending { message } => ("reboot_pending", message, true),
            Disp::Failed { error } => ("failed", &error.message, false),
            Disp::Cancelled { reason, .. } => ("cancelled", reason, false),
            Disp::SkippedVssMissing { reason } => ("skipped_vss_missing", reason, false),
        };
        Some(json!({
            "issue_id": i.id, "module_id": i.module_id, "title": i.title, "risk_score": i.risk_score,
            "repair_phase": i.effective_repair_phase(), "repair_status": st, "message": msg,
            "reboot_required": reb, "verified_resolved": null,
        }))
    }).collect()
}

async fn verify(
    eng: &Arc<DiagnosticEngine>,
    res: &mut [Value],
    fm: &mut Vec<Value>,
    can: &CancellationToken,
) -> (Vec<String>, bool, bool) {
    let settled = |r: &&Value| {
        matches!(
            r["repair_status"].as_str(),
            Some("fixed" | "nothing_to_remove")
        )
    };
    let mut seen = HashSet::new();
    let want: Vec<String> = res
        .iter()
        .filter(settled)
        .map(|r| s(r, "module_id").to_string())
        .filter(|m| seen.insert(m.to_ascii_lowercase()))
        .collect();
    if want.is_empty() {
        return (vec![], false, false);
    }
    let has = |id: &str, list: &[Arc<dyn DiagnosticModule>]| {
        list.iter().any(|m| m.id().eq_ignore_ascii_case(id))
    };
    let mods: Vec<_> = eng
        .modules()
        .iter()
        .filter(|m| want.iter().any(|w| w.eq_ignore_ascii_case(m.id())))
        .cloned()
        .collect();
    let mut vf = HashSet::new();
    for w in want.iter().filter(|w| !has(w, &mods)) {
        vf.insert(w.to_ascii_lowercase());
        fm.push(json!({"module_id": w, "error": "Module not registered for --verify."}));
    }
    let ver: Vec<String> = mods.iter().map(|m| m.id().into()).collect();
    if mods.is_empty() {
        return (ver, !vf.is_empty(), false);
    }
    let (resc, fails, can_f) = scan_mods(eng, &mods, can).await;
    for f in fails {
        vf.insert(s(&f, "module_id").to_ascii_lowercase());
        fm.push(f);
    }
    if !can_f {
        for r in res.iter_mut().filter(|r| {
            matches!(
                r["repair_status"].as_str(),
                Some("fixed" | "nothing_to_remove")
            )
        }) {
            let (mid, iid) = (s(r, "module_id"), s(r, "issue_id"));
            if has(mid, &mods) && !vf.contains(&mid.to_ascii_lowercase()) {
                let open = resc
                    .iter()
                    .any(|i| i.id.eq_ignore_ascii_case(iid) && !i.is_fixed);
                r["verified_resolved"] = json!(!open);
            }
        }
    }
    (ver, !vf.is_empty(), can_f)
}

fn str_list(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn render_text(v: &Value) -> String {
    let mode_label = match s(v, "mode") {
        "dry_run" => "DRY RUN",
        "repair" => "REPAIR",
        "refused" => "REFUSED",
        other => other,
    };
    let mut o = format!("Mode: {}\n", mode_label.to_ascii_uppercase());
    let req_ids = str_list(&v["requested_ids"]);
    if !req_ids.is_empty() {
        let _ = writeln!(o, "Requested IDs: {}", req_ids.join(", "));
    }
    for r in v["refusals"].as_array().into_iter().flatten() {
        let raw_id = s(r, "issue_id");
        let id = if raw_id.is_empty() { "<batch>" } else { raw_id };
        let _ = writeln!(o, "[REFUSED] {id} ({}): {}", s(r, "code"), s(r, "reason"));
    }
    let vss = &v["vss"];
    if vss["requested"] == true || vss["missing_aborted"] == true {
        let ok = vss["success"]
            .as_bool()
            .map_or("none", |b| if b { "true" } else { "false" });
        let _ = writeln!(
            o,
            "[VSS] requested={} success={ok} aborted={} {}",
            vss["requested"] == true,
            vss["missing_aborted"] == true,
            s(vss, "message")
        );
    }
    for item in v["plan"].as_array().into_iter().flatten() {
        let _ = writeln!(
            o,
            "[PLAN] {} | module={} | risk={} | phase={} | reboot={} | allow_high_risk_required={}",
            s(item, "issue_id"),
            s(item, "module_id"),
            s(item, "risk_score"),
            s(item, "repair_phase_label"),
            item["requires_reboot"] == true,
            item["requires_allow_high_risk"] == true
        );
        let _ = writeln!(o, "  Title: {}", s(item, "title"));
        let rec = s(item, "recommended_fix");
        if !rec.is_empty() {
            let _ = writeln!(o, "  Recommended: {rec}");
        }
        for (idx, step) in str_list(&item["fix_steps"]).iter().enumerate() {
            let _ = writeln!(o, "  Step {}: {step}", idx + 1);
        }
        let keys = str_list(&item["registry_keys"]);
        if !keys.is_empty() {
            let _ = writeln!(o, "  Registry keys: {}", keys.join(", "));
        }
        let baks = str_list(&item["backup_targets"]);
        if !baks.is_empty() {
            let _ = writeln!(o, "  Backup targets: {}", baks.join(", "));
        }
    }
    for res in v["results"].as_array().into_iter().flatten() {
        let verified = res["verified_resolved"]
            .as_bool()
            .map_or("none", |b| if b { "true" } else { "false" });
        let _ = writeln!(
            o,
            "[{}] {} | reboot_required={} | verified_resolved={verified} | {}",
            s(res, "repair_status"),
            s(res, "issue_id"),
            res["reboot_required"] == true,
            s(res, "message")
        );
    }
    if v["verify_requested"] == true {
        let ver = str_list(&v["verified_modules"]);
        if !ver.is_empty() {
            let _ = writeln!(o, "Verified modules: {}", ver.join(", "));
        }
    }
    for f in v["failed_modules"].as_array().into_iter().flatten() {
        let _ = writeln!(
            o,
            "[FAILED MODULE] {}: {}",
            s(f, "module_id"),
            s(f, "error")
        );
    }
    let code = v["exit_code"].as_u64().unwrap_or(0) as u8;
    let _ = writeln!(o, "Exit code {code}: {}", ec::describe(code));
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::OutputOptions;
    use crate::engine::issue::Severity;
    use crate::modules::{FixProgress, ModuleProgress};
    use crate::safety::restore_point::RestorePointService as Rp;
    use crate::utils::test_tmp::TempDir;
    use std::sync::{Mutex, atomic::AtomicUsize as Au, atomic::Ordering::SeqCst};
    use tokio::sync::mpsc::Sender;
    type Log = Arc<Mutex<Vec<String>>>;
    type Mod = Arc<dyn DiagnosticModule>;
    struct Fm(&'static str, Mutex<Vec<Vec<Issue>>>, Au, Log, &'static str);
    #[async_trait::async_trait]
    impl DiagnosticModule for Fm {
        fn id(&self) -> &'static str {
            self.0
        }
        fn name(&self) -> &'static str {
            self.0
        }
        fn description(&self) -> &'static str {
            "T"
        }
        fn icon(&self) -> &'static str {
            "*"
        }
        async fn scan(&self, _: Option<Sender<ModuleProgress>>) -> Result<Vec<Issue>, String> {
            let (i, b) = (self.2.fetch_add(1, SeqCst), self.1.lock().unwrap());
            Ok(b.get(i).or_else(|| b.last()).cloned().unwrap_or_default())
        }
        async fn fix(&self, id: &str, _: Option<Sender<FixProgress>>) -> Result<String, String> {
            self.3.lock().unwrap().push(id.into());
            Ok(self.4.into())
        }
    }
    // flags: 1=high, 2=reboot, 4=advice, 8=fixed, 16=pending, 32=bcd_steps
    fn mk_i(id: &str, m: &str, fl: u8) -> Issue {
        let (s, rs) = (Severity::Warning, RiskScore::Low);
        let mut x = Issue::new(id, m, id, "C", s, rs, "d", "t", "f", vec![]);
        if fl & 1 != 0 {
            x.risk_score = RiskScore::High;
        }
        x.requires_reboot = fl & 2 != 0;
        x.advice_only = fl & 4 != 0;
        x.is_fixed = fl & 8 != 0;
        x.is_reboot_pending = fl & 16 != 0;
        if fl & 32 != 0 {
            let (a, b) = (r"Back up HKLM\SYSTEM\Power", r"reg add HKLM\SOFTWARE\X /f");
            x.fix_steps = vec![a.into(), b.into()];
        }
        x
    }
    fn fm(id: &'static str, sp: &[(&str, u8)], l: &Log) -> Arc<Fm> {
        let v = sp.iter().map(|&(i, f)| mk_i(i, id, f)).collect();
        Arc::new(Fm(id, Mutex::new(vec![v]), Au::new(0), l.clone(), "Ok"))
    }
    fn ev(mods: Vec<Mod>, rp: Rp, identity: Identity) -> CliFixEnv {
        let engine = Arc::new(DiagnosticEngine::with_modules(mods).with_restore_points(rp));
        let cancel = CancellationToken::new();
        CliFixEnv {
            config: AppConfig::default(),
            engine,
            cancel,
            initial_issues: None,
            identity,
        }
    }
    // rf flags: 1=dry_run, 2=no_vss, 4=allow_high_risk, 8=verify, 16=redact
    async fn rf(ids: &str, f: u8, env: &CliFixEnv) -> (u8, Value) {
        let output = OutputOptions {
            json: true,
            redact: f & 16 != 0,
        };
        let o = CliFixOptions {
            raw_fix_ids: vec![ids.into()],
            dry_run: f & 1 != 0,
            no_vss: f & 2 != 0,
            allow_high_risk: f & 4 != 0,
            verify: f & 8 != 0,
            output,
        };
        let out = run_targeted_fix_with(&o, env).await;
        (
            out.exit_code,
            serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap(),
        )
    }
    #[tokio::test]
    async fn fix_refusal_dry_run_vss_phase_verify_and_redact() {
        let (dir, log): (TempDir, Log) = (TempDir::new("cf_all"), Arc::default());
        let pack = |sp: &[(&'static str, &[(&str, u8)])]| -> Vec<Mod> {
            sp.iter()
                .map(|&(id, items)| fm(id, items, &log) as Mod)
                .collect()
        };
        let mods = pack(&[
            ("network", &[("net_dns", 0)]),
            ("clock_restart", &[("clock_offset", 0)]),
            ("tweaks", &[("tweak_bcd", 35)]),
            ("whea", &[("whea_mem", 4)]),
            ("storage", &[("st_fix", 8)]),
            ("page_file", &[("pf_wait", 16)]),
        ]);
        let env = ev(mods, Rp::declined(), Identity::default());
        let refs = [
            ("bad id", 0, &["invalid_fix_id"][..]),
            ("whea_mem", 0, &["advice_only"]),
            ("whea_mem", 1, &["advice_only"]),
            ("miss", 0, &["unknown_issue"]),
            ("net_dns,tweak_bcd", 0, &["high_risk_requires_approval"]),
            (
                "net_dns,whea_mem,miss,st_fix,pf_wait",
                0,
                &[
                    "advice_only",
                    "unknown_issue",
                    "already_fixed",
                    "reboot_pending",
                ],
            ),
        ];
        for (ids, f, exp) in refs {
            let (c, r) = rf(ids, f, &env).await;
            let arr = r["refusals"].as_array().unwrap();
            let got: Vec<_> = arr.iter().filter_map(|e| e["code"].as_str()).collect();
            assert_eq!(
                (c, r["mode"].as_str(), got.as_slice()),
                (8, Some("refused"), exp),
                "{ids}"
            );
        }
        let to = CliFixOptions {
            raw_fix_ids: vec!["bad id".into()],
            ..Default::default()
        };
        let txt = run_targeted_fix_with(&to, &env).await;
        assert!(txt.exit_code == 8 && txt.stdout.is_none() && txt.stderr.is_some());
        let (c, p) = rf("tweak_bcd,clock_offset", 1, &env).await;
        let rk = p["plan"][1]["registry_keys"].as_array().unwrap().len();
        let p0 = p["plan"][0]["issue_id"] == "clock_offset";
        let hi = p["plan"][1]["requires_allow_high_risk"] == true;
        assert!(
            c == 0
                && p["mode"] == "dry_run"
                && p0
                && hi
                && rk == 2
                && log.lock().unwrap().is_empty()
        );
        let ve = ev(
            pack(&[("tweaks", &[("tp", 0)])]),
            Rp::declined(),
            Identity::default(),
        );
        let (bc, br) = rf("tp", 0, &ve).await;
        let sk = br["results"][0]["repair_status"] == "skipped_vss_missing";
        assert!(bc == 3 && br["vss"]["missing_aborted"] == true && sk);
        assert!(rf("tp", 2, &ve).await.0 == 0 && *log.lock().unwrap() == ["tp"]);
        log.lock().unwrap().clear();
        let am = pack(&[
            ("storage", &[("st_rb", 2), ("st_tmp", 0)]),
            ("system_integrity", &[("sys_sfc", 0), ("sys_dism", 1)]),
            ("tweaks", &[("tweak_svc_dhcp", 0), ("tweak_pol", 0)]),
            ("network", &[("net_dns", 0)]),
            ("clock_restart", &[("clock_offset", 0)]),
        ]);
        let all = "st_rb,sys_sfc,sys_dism,st_tmp,tweak_pol,clock_offset,net_dns,tweak_svc_dhcp";
        let env2 = ev(am, Rp::created(), Identity::default());
        assert_eq!(rf(all, 4, &env2).await.0, 0);
        let ord = "tweak_svc_dhcp,net_dns,clock_offset,tweak_pol,st_tmp,sys_dism,sys_sfc,st_rb";
        assert_eq!(log.lock().unwrap().join(","), ord);
        let sf = crate::engine::scan_diff::SCAN_SNAPSHOT_FILE_NAME;
        let snap = dir.write_file(sf, br#"{"format":1}"#);
        let (net, tw) = (
            fm("network", &[("n1", 0)], &log),
            fm("tweaks", &[("tw1", 0)], &log),
        );
        net.1.lock().unwrap().push(vec![]);
        tw.1.lock().unwrap().push(vec![mk_i("tw1", "tweaks", 0)]);
        let (pf, st) = (
            fm("page_file", &[("p1", 2)], &log),
            fm("storage", &[("s1", 0)], &log),
        );
        let vs = ev(
            vec![net.clone(), tw.clone(), pf.clone(), st.clone()],
            Rp::created(),
            Identity::default(),
        );
        let (vc, vr) = rf("n1,tw1,p1", 8, &vs).await;
        let sc: Vec<_> = [&net, &tw, &pf, &st]
            .iter()
            .map(|m| m.2.load(SeqCst))
            .collect();
        let vm = vr["verified_modules"] == json!(["network", "tweaks"]);
        assert!(
            vc == 3
                && sc == [2, 2, 1, 1]
                && vm
                && std::fs::read(&snap).unwrap() == br#"{"format":1}"#
        );
        let mut ri = mk_i("net_dns", "network", 0);
        let can = r"C:\Users\AliceDev WS-99";
        ri.title = can.into();
        let rm = Arc::new(Fm(
            "network",
            Mutex::new(vec![vec![ri]]),
            Au::new(0),
            log,
            can,
        ));
        let id = Identity {
            profile: r"C:\Users\AliceDev".into(),
            user: "AliceDev".into(),
            computer: "WS-99".into(),
            domain: "CORP".into(),
        };
        let renv = ev(vec![rm], Rp::created(), id);
        for (dry, json) in [(false, true), (false, false), (true, true), (true, false)] {
            let output = OutputOptions { json, redact: true };
            let o = CliFixOptions {
                raw_fix_ids: vec!["net_dns".into()],
                dry_run: dry,
                output,
                ..Default::default()
            };
            let low = run_targeted_fix_with(&o, &renv)
                .await
                .stdout
                .unwrap()
                .to_lowercase();
            assert!(!low.contains("alicedev") && !low.contains("ws-99"));
        }
    }
}
