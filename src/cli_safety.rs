//! Headless CLI commands for backup listing, rollback, and archive management.

use crate::app::scan_state::ScanState;
pub use crate::cli::output::{CliOutcome, OutputOptions as SafetyOutputOptions};
use crate::cli::output::{emit_json_outcome, redact_str};
pub use crate::cli::{MAX_ISSUE_ID_LEN, validate_issue_id};
use crate::config::{AppConfig, ArchivedFinding};
use crate::engine::exit_code as ec;
use crate::safety::audit::AuditLogger;
pub use crate::safety::reg_backup::{BackupInspection, BackupIntegrityStatus, validate_backup_id};
use crate::safety::reg_backup::{
    BackupLookupError as LookErr, BackupVerificationFailure as VerFail, RegBackupManager,
    RestoreError,
};
use crate::safety::restore_point::{self, RestorePoint, RestorePointService};
use crate::utils::{
    cmd::{CommandRunner, SystemCommandRunner},
    crash_report::Identity,
};
use chrono::Local;
use serde_json::{Value, json};
use std::{
    fmt::Write as _,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

pub type RestorePointsFuture =
    Pin<Box<dyn Future<Output = Result<Vec<RestorePoint>, String>> + Send>>;
pub type ListRestorePointsFn = Box<dyn Fn() -> RestorePointsFuture + Send + Sync>;

pub struct SafetyCliEnv {
    pub backup_manager: RegBackupManager,
    pub restore_points: RestorePointService,
    pub list_restore_points: Option<ListRestorePointsFn>,
    pub runner: Arc<dyn CommandRunner>,
    pub audit_logger: AuditLogger,
    pub config_path: PathBuf,
    pub scan_state_path: Option<PathBuf>,
    pub identity: Identity,
}

impl SafetyCliEnv {
    pub fn real() -> Self {
        Self {
            backup_manager: RegBackupManager::new(),
            restore_points: RestorePointService::real(),
            list_restore_points: None,
            runner: Arc::new(SystemCommandRunner::new()),
            audit_logger: AuditLogger::real(),
            config_path: AppConfig::config_path(),
            scan_state_path: Some(ScanState::file_path()),
            identity: Identity::of_this_pc(),
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn opt(v: &mut Value, k: &str, x: Option<impl serde::Serialize>) {
    if let Some(val) = x {
        v[k] = json!(val);
    }
}

pub async fn run_backups(o: SafetyOutputOptions) -> CliOutcome {
    run_backups_with(o, &SafetyCliEnv::real()).await
}

pub async fn run_backups_with(opts: SafetyOutputOptions, env: &SafetyCliEnv) -> CliOutcome {
    let dir = env.backup_manager.backup_dir();
    let (backups, berr, code) = match env.backup_manager.inspect_backups() {
        Ok(x) => (x, None, ec::OK),
        Err(e) => (Vec::new(), Some(e), ec::INTERNAL_ERROR),
    };
    let (q, res) = if let Some(ref f) = env.list_restore_points {
        (true, Some(f().await))
    } else if env.restore_points.is_live() {
        (true, Some(query_rps(&*env.runner).await))
    } else {
        (false, None)
    };
    let (pts, rerr) = match res {
        Some(Ok(p)) => (p.iter().map(|x| json!({"sequence": x.sequence, "description": x.description, "created": x.time_in(&Local)})).collect(), None),
        Some(Err(e)) => (Vec::new(), Some(e)),
        None => (Vec::new(), None),
    };
    let st = if code == 0 { "ok" } else { "error" };
    let mut v = json!({
        "status": st, "exit_code": code, "backup_dir": dir.to_string_lossy(),
        "backups": backups, "restore_points_queried": q, "restore_points": pts,
    });
    opt(&mut v, "backups_error", berr);
    opt(&mut v, "restore_points_error", rerr);
    let out = emit_json_outcome(code, v.clone(), opts, &env.identity, false, fmt_backups);
    if !opts.json
        && code != 0
        && let Some(e) = v["backups_error"].as_str()
    {
        return CliOutcome::both(
            code,
            out.stdout.unwrap_or_default(),
            redact_str(e, opts.redact, &env.identity),
        );
    }
    out
}

fn rb_v(
    i: Option<&BackupInspection>,
    id: &str,
    code: u8,
    dry: bool,
    imp: bool,
    msg: String,
    tag: Option<&str>,
) -> Value {
    let (ok, st) = (code == 0, if code == 0 { "ok" } else { "error" });
    let mut v = json!({
        "status": st, "exit_code": code, "dry_run": dry, "backup_id": i.map_or(id, |x| &x.id),
        "would_import": ok, "imported": imp, "message": msg,
    });
    if let Some(x) = i {
        v["timestamp"] = json!(x.timestamp);
        v["description"] = json!(x.description);
        v["key_path"] = json!(x.key_path);
        v["file_path"] = json!(x.file_path);
        v["expected_sha256"] = json!(x.expected_sha256);
        v["integrity_status"] = json!(x.integrity_status);
        opt(&mut v, "actual_sha256", x.actual_sha256.as_deref());
    }
    opt(&mut v, "error_code", tag);
    v
}

pub async fn run_rollback(id: &str, dry: bool, o: SafetyOutputOptions) -> CliOutcome {
    run_rollback_with(id, dry, o, &SafetyCliEnv::real()).await
}

pub async fn run_rollback_with(
    id: &str,
    dry: bool,
    opts: SafetyOutputOptions,
    env: &SafetyCliEnv,
) -> CliOutcome {
    let v = if dry {
        match env.backup_manager.verify_backup(id) {
            Ok(i) => rb_v(
                Some(&i),
                id,
                0,
                true,
                false,
                format!("Dry run ok for {}.", i.key_path),
                None,
            ),
            Err(e) => rb_err(id, true, e).0,
        }
    } else {
        match env
            .backup_manager
            .restore_backup_with(&*env.runner, id)
            .await
        {
            Ok(o) => {
                env.audit_logger.log(
                    "RESTORE",
                    "reg_backup",
                    "Registry rollback",
                    "SUCCESS",
                    &o.message,
                );
                rb_v(Some(&o.inspection), id, 0, false, true, o.message, None)
            }
            Err(e) => {
                let (v, log) = rb_err(id, false, e);
                if log {
                    env.audit_logger.log(
                        "RESTORE",
                        "reg_backup",
                        "Registry rollback",
                        "FAILED",
                        s(&v, "message"),
                    );
                }
                v
            }
        }
    };
    let code = v["exit_code"].as_u64().unwrap_or(5) as u8;
    emit_json_outcome(code, v, opts, &env.identity, code != 0, fmt_rb)
}

fn rb_err(id: &str, dry: bool, err: RestoreError) -> (Value, bool) {
    let (code, tag, msg, insp, log) = match err {
        RestoreError::Lookup(LookErr::InvalidId(m)) => {
            (ec::USAGE, "invalid_backup_id", m, None, false)
        }
        RestoreError::Lookup(LookErr::NotFound {
            stray_file_present: true,
        }) => (
            ec::FIX_FAILED,
            "missing_anchor",
            format!("{id} has no anchor."),
            None,
            true,
        ),
        RestoreError::Lookup(LookErr::NotFound {
            stray_file_present: false,
        }) => (
            ec::USAGE,
            "backup_not_found",
            format!("No backup '{id}'."),
            None,
            true,
        ),
        RestoreError::Lookup(LookErr::AnchorsUnreadable(d)) => {
            (ec::INTERNAL_ERROR, "anchors_unreadable", d, None, true)
        }
        RestoreError::Verification {
            inspection: i,
            failure: f,
        } => {
            let tag = match f {
                VerFail::UntrustedAnchor => "untrusted_anchor",
                VerFail::Sha256Mismatch => "integrity_mismatch",
                VerFail::FileMissing => "backup_file_missing",
                VerFail::ContentInvalid => "content_check_failed",
                VerFail::UnsafeOrUnreadable => "unsafe_path",
            };
            let msg = i
                .error
                .clone()
                .unwrap_or_else(|| format!("Backup '{id}' invalid."));
            (ec::FIX_FAILED, tag, msg, Some(i), true)
        }
        RestoreError::ImportFailed {
            inspection: i,
            message: m,
        } => (ec::FIX_FAILED, "import_failed", m, Some(i), true),
    };
    let mut v = rb_v(insp.as_deref(), id, code, dry, false, msg, Some(tag));
    if tag == "anchors_unreadable" {
        v["integrity_status"] = json!(BackupIntegrityStatus::Unreadable);
    }
    (v, log)
}

pub fn run_archive(id: &str, o: SafetyOutputOptions) -> CliOutcome {
    run_arch("archive", id, o, &SafetyCliEnv::real())
}
pub fn run_archive_with(id: &str, o: SafetyOutputOptions, e: &SafetyCliEnv) -> CliOutcome {
    run_arch("archive", id, o, e)
}
pub fn run_unarchive(id: &str, o: SafetyOutputOptions) -> CliOutcome {
    run_arch("unarchive", id, o, &SafetyCliEnv::real())
}
pub fn run_unarchive_with(id: &str, o: SafetyOutputOptions, e: &SafetyCliEnv) -> CliOutcome {
    run_arch("unarchive", id, o, e)
}

fn run_arch(act: &str, id: &str, opts: SafetyOutputOptions, env: &SafetyCliEnv) -> CliOutcome {
    let (code, chg, cnt, ent, tag, msg) = (|| -> (u8, bool, usize, Option<ArchivedFinding>, Option<&str>, String) {
        if let Err(e) = validate_issue_id(id) { return (ec::USAGE, false, 0, None, Some("invalid_issue_id"), e.to_string()); }
        let (mut cfg, st) = AppConfig::read_from(&env.config_path);
        if st.is_corrupt() {
            return (ec::INTERNAL_ERROR, false, 0, None, Some("config_corrupt"), st.warning().unwrap_or_else(|| "Corrupt config.".into()));
        }
        let n = cfg.archived_findings.len();
        let cur = cfg.archived_findings.iter().find(|e| e.id == id).cloned();
        let (ent, msg) = match (act, cur) {
            ("archive", Some(e)) => return (0, false, n, Some(e), None, format!("'{id}' already archived.")),
            ("archive", None) => {
                let title = title_of(env.scan_state_path.as_deref(), id).unwrap_or_else(|| id.into());
                let e = ArchivedFinding { id: id.into(), title, archived_at: Local::now().format("%Y-%m-%d").to_string() };
                cfg.archived_findings.push(e.clone());
                (e, format!("Archived '{id}'."))
            }
            (_, None) => return (0, false, n, None, None, format!("'{id}' not archived.")),
            (_, Some(e)) => { cfg.archived_findings.retain(|x| x.id != id); (e, format!("Unarchived '{id}'.")) }
        };
        match cfg.save_to(&env.config_path) {
            Ok(()) => (0, true, cfg.archived_findings.len(), Some(ent), None, msg),
            Err(e) => (ec::INTERNAL_ERROR, false, n, None, Some("config_save_failed"), format!("Save failed: {e}")),
        }
    })();
    let st = if code == 0 { "ok" } else { "error" };
    let mut v = json!({"status": st, "exit_code": code, "action": act, "issue_id": id, "changed": chg, "archived_count": cnt, "message": msg});
    opt(&mut v, "entry", ent);
    opt(&mut v, "error_code", tag);
    emit_json_outcome(code, v, opts, &env.identity, code != 0, |x| {
        s(x, "message").into()
    })
}

async fn query_rps(r: &dyn CommandRunner) -> Result<Vec<RestorePoint>, String> {
    let o = r
        .run_powershell(restore_point::LIST_SCRIPT, Duration::from_secs(30))
        .await?;
    if !o.success {
        return Err(format!(
            "Restore points failed ({:?}): {}",
            o.exit_code,
            o.error_detail()
        ));
    }
    Ok(restore_point::parse_restore_points(&o.stdout))
}

fn title_of(p: Option<&Path>, id: &str) -> Option<String> {
    ScanState::load_from(p?)?
        .issues
        .into_iter()
        .find(|i| i.id == id)
        .map(|i| i.title)
}

fn fmt_backups(v: &Value) -> String {
    let mut o = format!("Backups ({}):\n", s(v, "backup_dir"));
    if let Some(e) = v["backups_error"].as_str() {
        let _ = writeln!(o, "  [X] {e}");
    }
    for b in v["backups"].as_array().into_iter().flatten() {
        let _ = writeln!(
            o,
            "  - {} | {} | {}",
            s(b, "id"),
            s(b, "key_path"),
            s(b, "integrity_status")
        );
    }
    let _ = writeln!(o, "\nWindows restore points (VSS):");
    if let Some(e) = v["restore_points_error"].as_str() {
        let _ = writeln!(o, "  [!] {e}");
    } else if v["restore_points_queried"] != true {
        let _ = writeln!(o, "  (not queried)");
    } else if let Some(pts) = v["restore_points"].as_array().filter(|a| !a.is_empty()) {
        for p in pts {
            let _ = writeln!(
                o,
                "  - {} | {} | {}",
                p["sequence"],
                s(p, "description"),
                s(p, "created")
            );
        }
    } else {
        let _ = writeln!(o, "  (none)");
    }
    o.trim_end().into()
}

fn fmt_rb(v: &Value) -> String {
    let tag = if v["exit_code"] != 0 {
        "[X]"
    } else if v["dry_run"] == true {
        "[DRY-RUN]"
    } else {
        "[OK]"
    };
    let mut o = format!("{tag} Rollback {}\n", s(v, "backup_id"));
    for k in [
        "key_path",
        "timestamp",
        "integrity_status",
        "expected_sha256",
        "actual_sha256",
        "error_code",
        "message",
    ] {
        if let Some(val) = v[k].as_str() {
            let _ = writeln!(o, "  {k}: {val}");
        }
    }
    o.trim_end().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{Issue, RiskScore, Severity};
    use crate::safety::reg_backup::test_support::{text_of, utf16};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;
    const PEX: &[u8] =
        include_bytes!("../tests/fixtures/files/reg_export_session_manager_power.bin");
    const PK: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power";
    const PTS: &str = include_str!("../tests/fixtures/console/powershell_restore_points.txt");
    fn er() -> Arc<MockCommandRunner> {
        let r = MockCommandRunner::new();
        r.add_written_file("reg.exe export", 2, PEX);
        r.add_response("reg.exe export", CmdOutput::ok(""));
        r.add_response("reg.exe import", CmdOutput::ok(""));
        Arc::new(r)
    }
    fn sb(d: &TempDir, r: Arc<MockCommandRunner>) -> SafetyCliEnv {
        let id = Identity {
            profile: r"C:\Users\AliceDev".into(),
            user: "AliceDev".into(),
            computer: "WS-99".into(),
            domain: "CORP".into(),
        };
        SafetyCliEnv {
            backup_manager: RegBackupManager::with_dir(d.join("b")),
            restore_points: RestorePointService::inert(),
            list_restore_points: None,
            runner: r,
            audit_logger: AuditLogger::inert(),
            config_path: d.join("c.json"),
            scan_state_path: Some(d.join("s.json")),
            identity: id,
        }
    }
    fn jv(o: &CliOutcome) -> Value {
        serde_json::from_str(o.stdout.as_deref().unwrap()).unwrap()
    }
    fn imps(r: &MockCommandRunner) -> usize {
        r.executed()
            .iter()
            .filter(|c| c.starts_with("reg.exe import"))
            .count()
    }
    #[tokio::test]
    async fn backups_rollback_archive_and_redact_contracts() {
        let (j, jr) = (
            SafetyOutputOptions {
                json: true,
                redact: false,
            },
            SafetyOutputOptions {
                json: true,
                redact: true,
            },
        );
        let (d, r) = (TempDir::new("cs_all"), er());
        let mgr = RegBackupManager::with_dir(d.join("b"));
        let ok = mgr.export_key_with(&*r, PK, "AliceDev ok").await.unwrap();
        let bad = mgr.export_key_with(&*r, PK, "bad").await.unwrap();
        let miss = mgr.export_key_with(&*r, PK, "miss").await.unwrap();
        let wk_p = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
        let wk = mgr.export_key_with(&*r, wk_p, "w").await.unwrap();
        std::fs::write(
            &bad.file_path,
            utf16(&text_of(PEX).replace("dword:00000000", "dword:00000001")),
        )
        .unwrap();
        std::fs::remove_file(&miss.file_path).unwrap();
        let stray = "reg_20261219_000000_stray.reg";
        std::fs::write(d.join("b").join(stray), PEX).unwrap();
        let audit = AuditLogger::with_dir_and_size(d.join("l"), 1 << 20);
        let mut env = sb(&d, r.clone());
        env.audit_logger = audit.clone();
        env.list_restore_points = Some(Box::new(|| {
            Box::pin(async { Ok(restore_point::parse_restore_points(PTS)) })
        }));
        let bo = run_backups_with(jr, &env).await;
        let br = jv(&bo);
        assert!(bo.exit_code == 0 && br["backups"].as_array().unwrap().len() == 4);
        assert!(
            br["restore_points"].as_array().unwrap().len() == 7
                && !bo.stdout.unwrap().contains("AliceDev")
        );
        let dr = jv(&run_rollback_with(&ok.id, true, jr, &env).await);
        assert!(dr["dry_run"] == true && dr["imported"] == false && imps(&r) == 0);
        assert_eq!(dr["expected_sha256"], dr["actual_sha256"]);
        let lr = jv(&run_rollback_with(&ok.id, false, j, &env).await);
        assert!(
            lr["imported"] == true
                && imps(&r) == 1
                && audit
                    .recent_history()
                    .iter()
                    .any(|e| e.action_type == "RESTORE")
        );
        for (id, c, tag) in [
            ("../e.reg", 8, "invalid_backup_id"),
            ("", 8, "invalid_backup_id"),
            ("reg_m.reg", 8, "backup_not_found"),
            (stray, 3, "missing_anchor"),
            (bad.id.as_str(), 3, "integrity_mismatch"),
            (wk.id.as_str(), 3, "content_check_failed"),
            (miss.id.as_str(), 3, "backup_file_missing"),
        ] {
            let o = run_rollback_with(id, false, j, &env).await;
            assert!(o.exit_code == c && jv(&o)["error_code"] == tag, "{id}");
        }
        let fail = Arc::new(MockCommandRunner::new());
        fail.add_response("reg.exe import", CmdOutput::failed(1, "denied"));
        let mut fenv = sb(&d, fail);
        fenv.audit_logger = audit;
        assert_eq!(
            jv(&run_rollback_with(&ok.id, false, j, &fenv).await)["error_code"],
            "import_failed"
        );
        let i = Issue::new(
            "net_dns",
            "network",
            "DNS AliceDev",
            "N",
            Severity::Warning,
            RiskScore::Low,
            "",
            "",
            "",
            vec![],
        );
        ScanState::new(70, vec![i], vec![], None)
            .save_to(&d.join("s.json"))
            .unwrap();
        let a1 = run_archive_with("net_dns", jr, &env);
        assert!(
            a1.exit_code == 0
                && jv(&a1)["changed"] == true
                && !a1.stdout.unwrap().contains("AliceDev")
        );
        assert!(jv(&run_unarchive_with("net_dns", j, &env))["changed"] == true);
        assert_eq!(run_archive_with("../bad", j, &env).exit_code, 8);
        let bad_c = d.write_file("bad.json", b"{x");
        let cenv = SafetyCliEnv {
            config_path: bad_c.clone(),
            ..sb(&d, r.clone())
        };
        assert!(
            run_archive_with("net_dns", j, &cenv).exit_code == 5
                && std::fs::read(&bad_c).unwrap() == b"{x"
        );
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let (tgt, lnk) = (d.create_dir("jt"), d.join("jl"));
            let rec = RegBackupManager::with_dir(tgt.clone())
                .export_key_with(&*r, PK, "j")
                .await
                .unwrap();
            let cmd = crate::utils::cmd::system_program("cmd.exe").unwrap();
            let st = std::process::Command::new(cmd)
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&lnk)
                .arg(&tgt)
                .creation_flags(0x0800_0000)
                .output()
                .unwrap();
            assert!(st.status.success());
            let jenv = SafetyCliEnv {
                backup_manager: RegBackupManager::with_dir(lnk.clone()),
                ..sb(&d, r.clone())
            };
            let o = run_rollback_with(&rec.id, true, j, &jenv).await;
            let _ = std::fs::remove_dir(&lnk);
            assert!(
                o.exit_code == 5 && jv(&o)["error_code"] == "anchors_unreadable" && imps(&r) == 1
            );
        }
    }
}
