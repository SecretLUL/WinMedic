//! Critical Windows system folder ownership and ACL checks & non-recursive repair (never passes `/T`).

use crate::engine::issue::{Issue, RepairBenefit, RepairPhase, RiskScore, Severity};
use crate::modules::{ModuleConfig, Unchecked};
use crate::safety::reg_backup::RegBackupManager;
use crate::utils::acl::{
    self, ADMINISTRATORS_SID, Account, DirSecurity, Part, SYSTEM_SID, TRUSTED_INSTALLER_SID,
};
use crate::utils::cmd::CommandRunner;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const SYSTEM_ACL_ID_PREFIX: &str = "tweak_system_acl_";
pub const SYSTEM_ACL_ROOT_ID: &str = "tweak_system_acl_root";
pub const SYSTEM_ACL_WINDOWS_ID: &str = "tweak_system_acl_windows";
pub const SYSTEM_ACL_SYSTEM32_ID: &str = "tweak_system_acl_system32";
pub const SYSTEM_ACL_PROGRAM_FILES_ID: &str = "tweak_system_acl_program_files";
pub const SYSTEM_ACL_PROGRAM_FILES_X86_ID: &str = "tweak_system_acl_program_files_x86";
pub const SYSTEM_ACL_PROGRAM_DATA_ID: &str = "tweak_system_acl_program_data";
pub const SYSTEM_ACLS_NOT_CHECKED: &str = "Some critical Windows folder permissions were not checked: their security descriptors could not be read.";

const USERS_SID: &str = "S-1-5-32-545";
const AU_SID: &str = "S-1-5-11";
const CO_SID: &str = "S-1-3-0";
const APP_PKG_SID: &str = "S-1-15-2-1";
const RAPP_PKG_SID: &str = "S-1-15-2-2";
const CAP_PREFIX: &str = "S-1-15-3-";
const ADMIN_BITS: u32 = 0x1000_0000 | 0x4000_0000 | 0x0001_0000 | 0x0002;
const ICACLS_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub trait AclInspector: Send + Sync {
    fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String>;
}
pub struct Win32AclInspector;
impl AclInspector for Win32AclInspector {
    fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String> {
        acl::inspect_dir_security(path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemDirKind {
    Root,
    ProtectedSystemDir,
    ProgramData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemDirTarget {
    pub issue_id: &'static str,
    pub slug: &'static str,
    pub label: &'static str,
    pub path: PathBuf,
    pub kind: SystemDirKind,
    pub part: Part,
    pub default_owner_sid: &'static str,
    pub default_owner_name: &'static str,
    pub optional: bool,
}

pub fn system_dir_targets(windows_root: &Path) -> Vec<SystemDirTarget> {
    let r = PathBuf::from(format!(r"{}\", super::system_drive_letter(windows_root)));
    let ti = (TRUSTED_INSTALLER_SID, r"NT SERVICE\TrustedInstaller");
    let sy = (SYSTEM_SID, r"NT AUTHORITY\SYSTEM");
    macro_rules! tgts {
        ($($id:expr, $sl:expr, $lb:expr, $p:expr, $k:ident, $pt:ident, $o:ident, $opt:expr;)*) => {
            vec![$(SystemDirTarget {
                issue_id: $id, slug: $sl, label: $lb, path: $p,
                kind: SystemDirKind::$k, part: Part::$pt,
                default_owner_sid: $o.0, default_owner_name: $o.1, optional: $opt,
            }),*]
        };
    }
    tgts! {
        SYSTEM_ACL_ROOT_ID, "system_root", "System drive root", r.clone(), Root, Root, ti, false;
        SYSTEM_ACL_WINDOWS_ID, "windows", "Windows folder", windows_root.to_path_buf(), ProtectedSystemDir, Store, ti, false;
        SYSTEM_ACL_SYSTEM32_ID, "system32", "System32 folder", windows_root.join("System32"), ProtectedSystemDir, Store, ti, false;
        SYSTEM_ACL_PROGRAM_FILES_ID, "program_files", "Program Files folder", r.join("Program Files"), ProtectedSystemDir, Store, ti, false;
        SYSTEM_ACL_PROGRAM_FILES_X86_ID, "program_files_x86", "Program Files (x86) folder", r.join("Program Files (x86)"), ProtectedSystemDir, Store, ti, true;
        SYSTEM_ACL_PROGRAM_DATA_ID, "program_data", "ProgramData folder", r.join("ProgramData"), ProgramData, Folder, sy, false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffendingAccount {
    pub account: Account,
    pub has_inherited: bool,
    pub has_explicit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemAclFinding {
    pub current_owner: Account,
    pub untrusted_owner: Option<Account>,
    pub null_dacl: bool,
    pub offending_accounts: Vec<OffendingAccount>,
    pub missing_system: bool,
    pub missing_admins: bool,
    pub sddl: Option<String>,
}
impl SystemAclFinding {
    pub fn has_issue(&self) -> bool {
        self.untrusted_owner.is_some() || self.null_dacl || !self.offending_accounts.is_empty()
    }
    pub fn needs_inheritance_disable(&self) -> bool {
        self.offending_accounts.iter().any(|a| a.has_inherited)
    }
}

pub fn evaluate_dir_security(
    t: &SystemDirTarget,
    sec: &DirSecurity,
) -> Result<Option<SystemAclFinding>, String> {
    if !sec.exists {
        return if t.optional {
            Ok(None)
        } else {
            Err(format!("{} missing", t.path.display()))
        };
    }
    if sec.is_reparse_point || !sec.is_dir {
        return Err(format!("{} is not a regular dir", t.path.display()));
    }
    let owner = sec
        .owner
        .as_ref()
        .ok_or_else(|| format!("owner unreadable: {}", t.path.display()))?;
    let mask = acl::part_change_rights(t.part);
    let (null_dacl, off, miss_sys, miss_adm) = match sec.grants.as_ref() {
        None => (true, vec![], true, true),
        Some(grants) => {
            let (mut by_sid, mut sys, mut adm) =
                (BTreeMap::<String, OffendingAccount>::new(), false, false);
            for dg in grants {
                let sid = &dg.grant.account.sid;
                if !dg.grant.inherit_only && dg.grant.mask & ADMIN_BITS != 0 {
                    sys |= sid == SYSTEM_SID;
                    adm |= sid == ADMINISTRATORS_SID;
                }
                if (!dg.grant.inherit_only || t.part == Part::Store)
                    && dg.grant.mask & mask != 0
                    && !acl::is_trusted_sid(sid)
                {
                    let e = by_sid.entry(sid.clone()).or_insert(OffendingAccount {
                        account: dg.grant.account.clone(),
                        has_inherited: false,
                        has_explicit: false,
                    });
                    e.has_inherited |= dg.inherited;
                    e.has_explicit |= !dg.inherited;
                }
            }
            (false, by_sid.into_values().collect(), !sys, !adm)
        }
    };
    let f = SystemAclFinding {
        current_owner: owner.clone(),
        untrusted_owner: (!acl::is_trusted_sid(&owner.sid)).then(|| owner.clone()),
        null_dacl,
        offending_accounts: off,
        missing_system: miss_sys,
        missing_admins: miss_adm,
        sddl: sec.sddl.clone(),
    };
    Ok(f.has_issue().then_some(f))
}

pub fn is_valid_numeric_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-").is_some_and(|r| {
        !r.is_empty()
            && !r.starts_with('-')
            && !r.ends_with('-')
            && !r.contains("--")
            && r.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcaclsCommand {
    pub args: Vec<String>,
    pub summary: String,
}

/// Splits owner handover from DACL edits so `restore_owner` runs even on mid-way failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPlan {
    pub take_owner: Option<IcaclsCommand>,
    pub dacl_commands: Vec<IcaclsCommand>,
    pub restore_owner: Option<IcaclsCommand>,
    pub expected_owner_sid: Option<String>,
    pub expected_owner_name: Option<String>,
}
impl RepairPlan {
    pub fn is_empty(&self) -> bool {
        self.take_owner.is_none() && self.dacl_commands.is_empty() && self.restore_owner.is_none()
    }
    pub fn commands(&self) -> Vec<IcaclsCommand> {
        self.take_owner
            .iter()
            .chain(&self.dacl_commands)
            .chain(&self.restore_owner)
            .cloned()
            .collect()
    }
}

fn cmd(path: &str, args: &[&str], summary: String) -> IcaclsCommand {
    IcaclsCommand {
        args: std::iter::once(path)
            .chain(args.iter().copied())
            .map(str::to_string)
            .collect(),
        summary,
    }
}
fn std_grants(kind: SystemDirKind, sid: &str) -> &'static [&'static str] {
    match (kind, sid) {
        (SystemDirKind::ProtectedSystemDir, TRUSTED_INSTALLER_SID) => &["(F)", "(CI)(IO)(F)"],
        (SystemDirKind::Root | SystemDirKind::ProgramData, SYSTEM_SID | ADMINISTRATORS_SID) => {
            &["(OI)(CI)(F)"]
        }
        (SystemDirKind::ProtectedSystemDir, SYSTEM_SID | ADMINISTRATORS_SID) => {
            &["(M)", "(OI)(CI)(IO)(F)"]
        }
        (SystemDirKind::ProgramData | SystemDirKind::ProtectedSystemDir, CO_SID) => {
            &["(OI)(CI)(IO)(F)"]
        }
        (SystemDirKind::Root, USERS_SID) => &["(OI)(CI)(RX)", "(CI)(AD)"],
        (SystemDirKind::ProgramData, USERS_SID) => &["(OI)(CI)(RX)", "(CI)(WD,AD,WEA,WA)"],
        (SystemDirKind::ProtectedSystemDir, USERS_SID | APP_PKG_SID | RAPP_PKG_SID) => {
            &["(RX)", "(OI)(CI)(IO)(GR,GE)"]
        }
        (SystemDirKind::Root, AU_SID) => &["(OI)(CI)(IO)(M)", "(AD)"],
        _ => &[],
    }
}
fn push_g(args: &mut Vec<String>, sid: &str, perms: &[&str]) {
    for p in perms {
        args.extend(["/grant".into(), format!("*{sid}:{p}")]);
    }
}

/// Strips offending SIDs with `/remove:g` before re-granting standard ACEs, batched into one call.
pub fn build_repair_plan(t: &SystemDirTarget, f: &SystemAclFinding) -> Result<RepairPlan, String> {
    let p = t.path.to_string_lossy().into_owned();
    let mut dacl_commands = Vec::new();
    if t.kind != SystemDirKind::Root && (f.needs_inheritance_disable() || f.null_dacl) {
        dacl_commands.push(cmd(
            &p,
            &["/inheritance:d"],
            format!("Disable inheritance on {p}"),
        ));
    }
    let (mut args, mut steps) = (Vec::<String>::new(), Vec::<String>::new());
    if f.null_dacl {
        let sids: &[&str] = match t.kind {
            SystemDirKind::Root => &[SYSTEM_SID, ADMINISTRATORS_SID, USERS_SID, AU_SID],
            SystemDirKind::ProgramData => &[SYSTEM_SID, ADMINISTRATORS_SID, CO_SID, USERS_SID],
            SystemDirKind::ProtectedSystemDir => &[
                TRUSTED_INSTALLER_SID,
                SYSTEM_SID,
                ADMINISTRATORS_SID,
                CO_SID,
                USERS_SID,
                APP_PKG_SID,
                RAPP_PKG_SID,
            ],
        };
        for &sid in sids {
            push_g(&mut args, sid, std_grants(t.kind, sid));
        }
        steps.push(format!("Restore standard DACL on {p}"));
    } else {
        for (m, sid, lbl) in [
            (f.missing_system, SYSTEM_SID, "SYSTEM"),
            (f.missing_admins, ADMINISTRATORS_SID, "Administrators"),
        ] {
            if m {
                push_g(&mut args, sid, std_grants(t.kind, sid));
                steps.push(format!("ensure {lbl}"));
            }
        }
        for off in &f.offending_accounts {
            let sid = off.account.sid.as_str();
            if !is_valid_numeric_sid(sid) {
                return Err(format!("Unexpected SID '{sid}' on {p}"));
            }
            args.extend(["/remove:g".into(), format!("*{sid}")]);
            let g = match sid {
                USERS_SID | AU_SID => std_grants(t.kind, sid),
                APP_PKG_SID | RAPP_PKG_SID if t.kind == SystemDirKind::ProtectedSystemDir => {
                    std_grants(t.kind, sid)
                }
                APP_PKG_SID | RAPP_PKG_SID => &["(RX)"][..],
                _ if sid.starts_with(CAP_PREFIX) => &["(RX)"][..],
                _ => &[][..],
            };
            push_g(&mut args, sid, g);
            steps.push(format!("reset {}", off.account.name));
        }
    }
    if !args.is_empty() {
        let full = std::iter::once(p.clone()).chain(args).collect();
        dacl_commands.push(IcaclsCommand {
            args: full,
            summary: format!("Update DACL on {p}: {}", steps.join("; ")),
        });
    }
    let need_temp = !dacl_commands.is_empty() && f.current_owner.sid != ADMINISTRATORS_SID;
    let take_owner = need_temp.then(|| {
        cmd(
            &p,
            &["/setowner", &format!("*{ADMINISTRATORS_SID}")],
            format!("Temp owner Administrators on {p}"),
        )
    });
    let (restore_owner, expected_owner_sid, expected_owner_name) =
        if need_temp || f.untrusted_owner.is_some() {
            let keep = f.untrusted_owner.is_none()
                && matches!(
                    f.current_owner.sid.as_str(),
                    TRUSTED_INSTALLER_SID | SYSTEM_SID
                );
            let (sid, name) = if keep {
                let n = if f.current_owner.name.trim().is_empty() {
                    &f.current_owner.sid
                } else {
                    &f.current_owner.name
                };
                (f.current_owner.sid.as_str(), n.as_str())
            } else {
                (t.default_owner_sid, t.default_owner_name)
            };
            (
                Some(cmd(
                    &p,
                    &["/setowner", &format!("*{sid}")],
                    format!("Restore owner {name} on {p}"),
                )),
                Some(sid.into()),
                Some(name.into()),
            )
        } else {
            (None, None, None)
        };
    Ok(RepairPlan {
        take_owner,
        dacl_commands,
        restore_owner,
        expected_owner_sid,
        expected_owner_name,
    })
}

pub fn build_repair_commands(
    t: &SystemDirTarget,
    f: &SystemAclFinding,
) -> Result<Vec<IcaclsCommand>, String> {
    Ok(build_repair_plan(t, f)?.commands())
}

fn build_issue(t: &SystemDirTarget, f: &SystemAclFinding) -> Issue {
    let p = t.path.display();
    let mut det = vec![format!("Path: {p}")];
    if let Some(o) = &f.untrusted_owner {
        det.push(format!("Owner: {} ({})", o.name, o.sid));
    }
    if f.null_dacl {
        det.push("DACL: NULL".into());
    }
    for a in &f.offending_accounts {
        det.push(format!("ACE: {} ({})", a.account.name, a.account.sid));
    }
    let mut steps = vec![format!("Back up SDDL for {p}")];
    if let Ok(cmds) = build_repair_commands(t, f) {
        steps.extend(cmds.into_iter().map(|c| c.summary));
    }
    steps.push(format!("Re-read {p} permissions to verify"));
    let mut i = super::tweak_issue(
        t.issue_id, format!("{} permissions allow non-admin modification", t.label), Severity::Warning, RiskScore::High,
        format!("{p} allows non-admin modification, risking privilege escalation and broken Windows updates."),
        det.join("\n"), format!("Back up ACL and restore standard permissions on {p} (non-recursive)"), steps,
    ).with_repair_phase(RepairPhase::PoliciesAndServices).with_benefit(RepairBenefit::WindowsParts);
    i.is_selected = false;
    i
}

pub(crate) fn handles_issue(id: &str) -> bool {
    id.starts_with(SYSTEM_ACL_ID_PREFIX)
}

async fn inspect(insp: Arc<dyn AclInspector>, path: PathBuf) -> Result<DirSecurity, String> {
    tokio::task::spawn_blocking(move || insp.inspect_dir(&path))
        .await
        .map_err(|e| e.to_string())?
}

pub(crate) async fn scan(insp: &Arc<dyn AclInspector>, win: &Path, nc: &Unchecked) -> Vec<Issue> {
    let (mut issues, mut gap) = (vec![], false);
    for t in system_dir_targets(win) {
        match inspect(Arc::clone(insp), t.path.clone())
            .await
            .and_then(|s| evaluate_dir_security(&t, &s))
        {
            Ok(Some(f)) => issues.push(build_issue(&t, &f)),
            Ok(None) => {}
            Err(_) => gap = true,
        }
    }
    if gap {
        nc.push(SYSTEM_ACLS_NOT_CHECKED);
    }
    issues
}

async fn run_icacls(r: &dyn CommandRunner, c: &IcaclsCommand) -> Result<(), String> {
    let refs: Vec<_> = c.args.iter().map(String::as_str).collect();
    let out = r
        .run("icacls.exe", &refs, ICACLS_TIMEOUT)
        .await
        .map_err(|e| format!("icacls failed while trying to {} ({e})", c.summary))?;
    if !out.success {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        return Err(format!(
            "icacls exited {:?} while trying to {} ({detail})",
            out.exit_code, c.summary
        ));
    }
    Ok(())
}

pub(crate) async fn fix(
    id: &str,
    r: &dyn CommandRunner,
    _cfg: &ModuleConfig,
    bak_dir: &Path,
    win: &Path,
    insp: &Arc<dyn AclInspector>,
) -> Result<String, String> {
    let t = system_dir_targets(win)
        .into_iter()
        .find(|t| t.issue_id == id)
        .ok_or_else(|| format!("Unknown ACL id: {id}"))?;
    let p = t.path.display();
    let sec = inspect(Arc::clone(insp), t.path.clone())
        .await
        .map_err(|e| format!("Read failed ({e})."))?;
    let Some(f) = evaluate_dir_security(&t, &sec)? else {
        return Ok(format!("{p} already healthy."));
    };
    let plan = build_repair_plan(&t, &f)?;
    if plan.is_empty() {
        return Ok(format!("{p} requires no changes."));
    }
    let Some(sddl) = f.sddl.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(format!("Aborted: missing SDDL for {p}."));
    };
    let snap = format!(
        "# WinMedic ACL backup\n# Path: {p}\n# Owner: {} ({})\n\nSDDL={sddl}\n",
        f.current_owner.name, f.current_owner.sid
    );
    let (bd, tp, slug, desc) = (
        bak_dir.to_path_buf(),
        t.path.clone(),
        t.slug,
        format!("Before repairing {} ACL", t.label),
    );
    let bp = tokio::task::spawn_blocking(move || {
        RegBackupManager::with_dir(bd).save_folder_permissions_backup(&tp, slug, &desc, &snap)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("Backup aborted: {e}"))?
    .file_path;

    let mut took = false;
    if let Some(take) = &plan.take_owner {
        run_icacls(r, take)
            .await
            .map_err(|e| format!("{e} (bak: {bp})"))?;
        took = true;
    }
    for cmd in &plan.dacl_commands {
        if let Err(err) = run_icacls(r, cmd).await {
            let mut restore_note = String::new();
            if took && let Some(res) = &plan.restore_owner {
                if let Err(re) = run_icacls(r, res).await {
                    restore_note = format!(
                        "; ownership could not be restored and folder may remain owned by Administrators ({re})"
                    );
                }
            }
            return Err(format!("{err}{restore_note} (bak: {bp})"));
        }
    }
    if let Some(res) = &plan.restore_owner {
        run_icacls(r, res)
            .await
            .map_err(|e| format!("{e} (bak: {bp})"))?;
    }
    let after = inspect(Arc::clone(insp), t.path.clone())
        .await
        .map_err(|e| format!("Verify failed: {e}"))?;
    if evaluate_dir_security(&t, &after)?.is_some() {
        return Err(format!("ACL on {p} still too broad (bak: {bp})."));
    }
    if let Some(exp) = &plan.expected_owner_sid
        && !after
            .owner
            .as_ref()
            .is_some_and(|o| o.sid.eq_ignore_ascii_case(exp))
    {
        return Err(format!("Owner of {p} not restored (bak: {bp})."));
    }
    Ok(format!(
        "Restored non-recursive permissions on {p} (backup: {bp})."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::acl::{DirGrant, Grant};
    use crate::utils::cmd::{CmdOutput, MockCommandRunner};
    use crate::utils::test_tmp::TempDir;
    use std::collections::HashMap;
    use std::sync::Mutex;

    const FULL: u32 = 0x001F_01FF;
    const MOD: u32 = 0x0013_01BF;
    const RX: u32 = 0x0012_00A9;

    fn dg(s: &str, m: u32, inh: bool) -> DirGrant {
        let acct = Account {
            sid: s.into(),
            name: s.into(),
        };
        DirGrant {
            grant: Grant {
                account: acct,
                mask: m,
                inherit_only: false,
            },
            inherited: inh,
        }
    }
    fn sec(o: &str, g: Vec<DirGrant>) -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(Account {
                sid: o.into(),
                name: o.into(),
            }),
            grants: Some(g),
            sddl: Some("O:BA".into()),
        }
    }
    fn ok_sec(o: &str, m: u32) -> DirSecurity {
        sec(
            o,
            vec![
                dg(SYSTEM_SID, m, false),
                dg(ADMINISTRATORS_SID, m, false),
                dg(USERS_SID, RX, false),
            ],
        )
    }
    fn bad_root() -> DirSecurity {
        sec(
            "S-1-5-21-1-2-3-1001",
            vec![
                dg(AU_SID, FULL, false),
                dg(SYSTEM_SID, FULL, false),
                dg(ADMINISTRATORS_SID, FULL, false),
                dg(USERS_SID, FULL, false),
                dg("S-1-15-3-65536-1", FULL, false),
            ],
        )
    }
    fn tgt(id: &str) -> SystemDirTarget {
        system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == id)
            .unwrap()
    }

    struct Seq(Mutex<HashMap<String, Vec<Result<DirSecurity, String>>>>);
    impl AclInspector for Seq {
        fn inspect_dir(&self, p: &Path) -> Result<DirSecurity, String> {
            let mut m = self.0.lock().unwrap();
            let q = m
                .get_mut(&p.to_string_lossy().to_ascii_lowercase())
                .unwrap();
            if q.len() > 1 {
                q.remove(0)
            } else {
                q[0].clone()
            }
        }
    }
    fn seq_one(p: &str, v: Vec<Result<DirSecurity, String>>) -> Arc<dyn AclInspector> {
        Arc::new(Seq(Mutex::new(HashMap::from([(p.into(), v)]))))
    }

    #[tokio::test]
    async fn scan_plan_and_fix_invariants() {
        let (win, cfg) = (Path::new(r"C:\Windows"), ModuleConfig::default());
        let all = |ov: Option<(&str, Result<DirSecurity, String>)>| -> Arc<dyn AclInspector> {
            let ok_r = ok_sec(TRUSTED_INSTALLER_SID, FULL);
            let ok_p = ok_sec(TRUSTED_INSTALLER_SID, MOD);
            let mut m = HashMap::from([
                (r"c:\".into(), vec![Ok(ok_r)]),
                (r"c:\windows".into(), vec![Ok(ok_p.clone())]),
                (r"c:\windows\system32".into(), vec![Ok(ok_p.clone())]),
                (r"c:\program files".into(), vec![Ok(ok_p.clone())]),
                (r"c:\program files (x86)".into(), vec![Ok(ok_p)]),
                (r"c:\programdata".into(), vec![Ok(ok_sec(SYSTEM_SID, FULL))]),
            ]);
            if let Some((k, v)) = ov {
                m.insert(k.into(), vec![v]);
            }
            Arc::new(Seq(Mutex::new(m)))
        };
        for (ov, exp_id, exp_note) in [
            (None, None, false),
            (
                Some((r"c:\program files (x86)", Ok(DirSecurity::missing()))),
                None,
                false,
            ),
            (
                Some((r"c:\", Ok(bad_root()))),
                Some(SYSTEM_ACL_ROOT_ID),
                false,
            ),
            (Some((r"c:\", Err("d".into()))), None, true),
        ] {
            let nc = Unchecked::default();
            let i = scan(&all(ov), win, &nc).await;
            assert!(
                i.first().map(|x| x.id.as_str()) == exp_id && !nc.notes().is_empty() == exp_note
            );
        }

        let r = tgt(SYSTEM_ACL_ROOT_ID);
        let cmds = build_repair_commands(
            &r,
            &evaluate_dir_security(&r, &bad_root()).unwrap().unwrap(),
        )
        .unwrap();
        let rm = cmds[1]
            .args
            .windows(2)
            .position(|w| w[0] == "/remove:g" && w[1] == format!("*{USERS_SID}"))
            .unwrap();
        let gr = cmds[1]
            .args
            .windows(2)
            .position(|w| w[0] == "/grant" && w[1] == format!("*{USERS_SID}:(OI)(CI)(RX)"))
            .unwrap();
        assert!(
            cmds.len() == 3
                && rm < gr
                && cmds
                    .iter()
                    .all(|c| !c.args.iter().any(|a| a.eq_ignore_ascii_case("/T")))
                && cmds[2].args[2] == format!("*{TRUSTED_INSTALLER_SID}")
        );
        let mut bad_sid = ok_sec(TRUSTED_INSTALLER_SID, FULL);
        bad_sid
            .grants
            .as_mut()
            .unwrap()
            .push(dg("BAD;calc", FULL, false));
        assert!(
            build_repair_commands(&r, &evaluate_dir_security(&r, &bad_sid).unwrap().unwrap())
                .is_err()
        );

        let tmp = TempDir::new("acl_fix");
        let bak = tmp.path().join("bak");
        let rr = MockCommandRunner::with_default_success();
        fix(
            SYSTEM_ACL_ROOT_ID,
            &rr,
            &cfg,
            &bak,
            win,
            &seq_one(
                r"c:\",
                vec![Ok(bad_root()), Ok(ok_sec(TRUSTED_INSTALLER_SID, FULL))],
            ),
        )
        .await
        .unwrap();
        assert!(
            RegBackupManager::with_dir(bak).list_backups()[0].kind
                == crate::safety::reg_backup::BackupKind::FolderPermissions
                && rr.executed().iter().all(|c| !c.contains(" /T"))
        );

        let (mut rep, mut nos, fb) = (bad_root(), bad_root(), tmp.path().join("file"));
        rep.is_reparse_point = true;
        nos.sddl = None;
        std::fs::write(&fb, b"x").unwrap();
        for (s, bd, exp_c) in [
            (vec![Ok(rep)], tmp.path().join("b1"), false),
            (vec![Ok(nos)], tmp.path().join("b2"), false),
            (vec![Ok(bad_root())], fb, false),
            (
                vec![Ok(bad_root()), Ok(bad_root())],
                tmp.path().join("b3"),
                true,
            ),
        ] {
            let m = MockCommandRunner::with_default_success();
            assert!(
                fix(SYSTEM_ACL_ROOT_ID, &m, &cfg, &bd, win, &seq_one(r"c:\", s))
                    .await
                    .is_err()
                    && !m.executed().is_empty() == exp_c
            );
        }
        let mut bpf = ok_sec(TRUSTED_INSTALLER_SID, MOD);
        bpf.grants.as_mut().unwrap().push(dg(USERS_SID, FULL, true));
        for (pat, exp_res) in [
            ("/setowner", false),
            ("/inheritance:d", true),
            ("/remove:g", true),
        ] {
            let m = MockCommandRunner::with_default_success();
            m.add_response(pat, CmdOutput::failed(5, "d"));
            assert!(
                fix(
                    SYSTEM_ACL_PROGRAM_FILES_ID,
                    &m,
                    &cfg,
                    &tmp.path().join("rb"),
                    win,
                    &seq_one(r"c:\program files", vec![Ok(bpf.clone())])
                )
                .await
                .is_err()
                    && m.executed()
                        .last()
                        .is_some_and(|c| c.contains(TRUSTED_INSTALLER_SID))
                        == exp_res
            );
        }
        // Double failure: DACL fails with stdout-only error AND restore_owner fails.
        let m2 = MockCommandRunner::with_default_success();
        m2.add_response(
            "/inheritance:d",
            CmdOutput {
                stdout: "dacl_stdout_err".into(),
                stderr: String::new(),
                exit_code: Some(5),
                success: false,
            },
        );
        m2.add_response(
            &format!("/setowner *{TRUSTED_INSTALLER_SID}"),
            CmdOutput::failed(5, "owner_restore_err"),
        );
        let double_err = fix(
            SYSTEM_ACL_PROGRAM_FILES_ID,
            &m2,
            &cfg,
            &tmp.path().join("rb2"),
            win,
            &seq_one(r"c:\program files", vec![Ok(bpf)]),
        )
        .await
        .unwrap_err();
        assert!(
            double_err.contains("dacl_stdout_err") && double_err.contains("owner_restore_err"),
            "{double_err}"
        );
        #[cfg(windows)]
        {
            let p = Win32AclInspector.inspect_dir(tmp.path()).unwrap();
            assert!(p.exists && p.is_dir && !p.is_reparse_point && p.sddl.is_some());
        }
    }
}
