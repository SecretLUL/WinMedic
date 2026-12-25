//! Critical Windows system folder ownership and ACL integrity check & repair.
//!
//! Taking ownership of `C:\`, `C:\Program Files`, or `C:\Windows` — or granting
//! `Users` / `Authenticated Users` Full Control there — creates a local
//! privilege escalation risk, breaks Windows Update and Store apps, and causes
//! WinMedic's own elevated auto-relaunch after an update to refuse to run.
//!
//! Detection reads each folder's security descriptor directly via Win32 SIDs
//! and access masks ([`crate::utils::acl`]) without spawning subprocesses or
//! parsing localized `icacls` text. Repair is strictly non-recursive (never
//! passes `/T`), backs up the current SDDL before changing anything,
//! temporarily takes ownership as `BUILTIN\Administrators` when editing DACLs
//! on folders owned by `TrustedInstaller`, `SYSTEM`, or an untrusted account,
//! targets only the offending non-admin SIDs using language-independent
//! `*S-1-...` syntax, always restores ownership afterward (even if a mid-way
//! DACL edit fails), and re-inspects the folder to verify.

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
const AUTHENTICATED_USERS_SID: &str = "S-1-5-11";
const CREATOR_OWNER_SID: &str = "S-1-3-0";
const ALL_APP_PACKAGES_SID: &str = "S-1-15-2-1";
const ALL_RESTRICTED_APP_PACKAGES_SID: &str = "S-1-15-2-2";
const CAPABILITY_SID_PREFIX: &str = "S-1-15-3-";

/// Access bits checked to confirm `SYSTEM` / `Administrators` still retain
/// effective modify/full permissions on a directory (`GENERIC_ALL`,
/// `GENERIC_WRITE`, `DELETE`, `FILE_WRITE_DATA`).
const ADMIN_ACCESS_CHECK_BITS: u32 = 0x1000_0000 | 0x4000_0000 | 0x0001_0000 | 0x0002;

/// How long one `icacls.exe` call may take. Windows passes an inheritable
/// change on to every file and folder below, which on `C:\` can be millions,
/// and a call stopped halfway leaves some of them with the old permissions
/// and some with the new. So this is only there to end one that hangs.
const ICACLS_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Read-only security descriptor inspection seam so tests never touch real
/// host system directories (`C:\`, `C:\Windows`, etc.).
pub trait AclInspector: Send + Sync {
    fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String>;
}

/// Production Win32 directory ACL inspector (no reparse-point following).
pub struct Win32AclInspector;

impl AclInspector for Win32AclInspector {
    fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String> {
        acl::inspect_dir_security(path)
    }
}

/// Which category of critical system directory a target represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemDirKind {
    /// System drive root (e.g. `C:\`).
    Root,
    /// Protected system folder owned by `TrustedInstaller` (`Windows`,
    /// `System32`, `Program Files`, `Program Files (x86)`).
    ProtectedSystemDir,
    /// `%ProgramData%`: owned by `SYSTEM`, allows non-admin `Users` to create
    /// files/folders (`WD,AD,WEA,WA`) but not delete/modify existing ones.
    ProgramData,
}

/// One critical Windows directory inspected by this submodule.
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

impl SystemDirTarget {
    fn allow_inheritance_disable(&self) -> bool {
        self.kind != SystemDirKind::Root
    }
}

/// Build the ordered list of critical Windows directories derived from
/// `windows_root` (e.g. `C:\Windows`).
pub fn system_dir_targets(windows_root: &Path) -> Vec<SystemDirTarget> {
    let drive = super::system_drive_letter(windows_root);
    let drive_root = PathBuf::from(format!(r"{drive}\"));
    vec![
        SystemDirTarget {
            issue_id: SYSTEM_ACL_ROOT_ID,
            slug: "system_root",
            label: "System drive root",
            path: drive_root.clone(),
            kind: SystemDirKind::Root,
            part: Part::Root,
            default_owner_sid: TRUSTED_INSTALLER_SID,
            default_owner_name: r"NT SERVICE\TrustedInstaller",
            optional: false,
        },
        SystemDirTarget {
            issue_id: SYSTEM_ACL_WINDOWS_ID,
            slug: "windows",
            label: "Windows folder",
            path: windows_root.to_path_buf(),
            kind: SystemDirKind::ProtectedSystemDir,
            part: Part::Store,
            default_owner_sid: TRUSTED_INSTALLER_SID,
            default_owner_name: r"NT SERVICE\TrustedInstaller",
            optional: false,
        },
        SystemDirTarget {
            issue_id: SYSTEM_ACL_SYSTEM32_ID,
            slug: "system32",
            label: "System32 folder",
            path: windows_root.join("System32"),
            kind: SystemDirKind::ProtectedSystemDir,
            part: Part::Store,
            default_owner_sid: TRUSTED_INSTALLER_SID,
            default_owner_name: r"NT SERVICE\TrustedInstaller",
            optional: false,
        },
        SystemDirTarget {
            issue_id: SYSTEM_ACL_PROGRAM_FILES_ID,
            slug: "program_files",
            label: "Program Files folder",
            path: drive_root.join("Program Files"),
            kind: SystemDirKind::ProtectedSystemDir,
            part: Part::Store,
            default_owner_sid: TRUSTED_INSTALLER_SID,
            default_owner_name: r"NT SERVICE\TrustedInstaller",
            optional: false,
        },
        SystemDirTarget {
            issue_id: SYSTEM_ACL_PROGRAM_FILES_X86_ID,
            slug: "program_files_x86",
            label: "Program Files (x86) folder",
            path: drive_root.join("Program Files (x86)"),
            kind: SystemDirKind::ProtectedSystemDir,
            part: Part::Store,
            default_owner_sid: TRUSTED_INSTALLER_SID,
            default_owner_name: r"NT SERVICE\TrustedInstaller",
            optional: true,
        },
        SystemDirTarget {
            issue_id: SYSTEM_ACL_PROGRAM_DATA_ID,
            slug: "program_data",
            label: "ProgramData folder",
            path: drive_root.join("ProgramData"),
            kind: SystemDirKind::ProgramData,
            part: Part::Folder,
            default_owner_sid: SYSTEM_SID,
            default_owner_name: r"NT AUTHORITY\SYSTEM",
            optional: false,
        },
    ]
}

/// One non-trusted account that holds overly permissive rights on a target
/// directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffendingAccount {
    pub account: Account,
    pub has_inherited: bool,
    pub has_explicit: bool,
}

/// Evaluated permission finding on a single critical Windows directory.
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
        self.offending_accounts.iter().any(|acc| acc.has_inherited)
    }
}

/// Evaluate a directory's read security descriptor against `target`.
///
/// Returns:
/// - `Ok(None)` when the folder is healthy (or optional and absent).
/// - `Ok(Some(finding))` when ownership or non-admin permissions are too wide.
/// - `Err(reason)` when the folder could not be safely judged (missing
///   required folder, reparse point, not a directory, or missing owner).
pub fn evaluate_dir_security(
    target: &SystemDirTarget,
    sec: &DirSecurity,
) -> Result<Option<SystemAclFinding>, String> {
    if !sec.exists {
        if target.optional {
            return Ok(None);
        }
        return Err(format!("{} does not exist", target.path.display()));
    }
    if sec.is_reparse_point {
        return Err(format!(
            "{} is a symbolic link or junction",
            target.path.display()
        ));
    }
    if !sec.is_dir {
        return Err(format!("{} is not a directory", target.path.display()));
    }
    let Some(owner) = sec.owner.as_ref() else {
        return Err(format!(
            "the owner of {} could not be read",
            target.path.display()
        ));
    };

    let untrusted_owner = (!acl::is_trusted_sid(&owner.sid)).then(|| owner.clone());
    let change_mask = acl::part_change_rights(target.part);

    let (null_dacl, offending_accounts, missing_system, missing_admins) = match sec.grants.as_ref()
    {
        None => (true, Vec::new(), true, true),
        Some(grants) => {
            let mut by_sid: BTreeMap<String, OffendingAccount> = BTreeMap::new();
            let mut has_system = false;
            let mut has_admins = false;

            for dg in grants {
                let sid = &dg.grant.account.sid;
                if !dg.grant.inherit_only && dg.grant.mask & ADMIN_ACCESS_CHECK_BITS != 0 {
                    if sid == SYSTEM_SID {
                        has_system = true;
                    } else if sid == ADMINISTRATORS_SID {
                        has_admins = true;
                    }
                }
                if (!dg.grant.inherit_only || target.part == Part::Store)
                    && dg.grant.mask & change_mask != 0
                    && !acl::is_trusted_sid(sid)
                {
                    let entry = by_sid
                        .entry(sid.clone())
                        .or_insert_with(|| OffendingAccount {
                            account: dg.grant.account.clone(),
                            has_inherited: false,
                            has_explicit: false,
                        });
                    if dg.inherited {
                        entry.has_inherited = true;
                    } else {
                        entry.has_explicit = true;
                    }
                }
            }

            (
                false,
                by_sid.into_values().collect(),
                !has_system,
                !has_admins,
            )
        }
    };

    let finding = SystemAclFinding {
        current_owner: owner.clone(),
        untrusted_owner,
        null_dacl,
        offending_accounts,
        missing_system,
        missing_admins,
        sddl: sec.sddl.clone(),
    };
    if finding.has_issue() {
        Ok(Some(finding))
    } else {
        Ok(None)
    }
}

/// Whether `sid` is a valid numeric Windows SID (`S-1-...`) safe to pass to
/// `icacls.exe` with the `*` prefix.
pub fn is_valid_numeric_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('-')
        && !rest.ends_with('-')
        && !rest.contains("--")
        && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// One `icacls.exe` invocation (strictly non-recursive; never contains `/T`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcaclsCommand {
    pub args: Vec<String>,
    pub summary: String,
}

/// Structured, strictly non-recursive `icacls.exe` repair plan for a single
/// system directory.
///
/// Separating temporary ownership handover (`take_owner`) and final owner
/// restoration (`restore_owner`) from `dacl_commands` lets [`fix`] guarantee
/// that `restore_owner` runs even if a mid-way DACL command fails, while
/// [`Self::commands`] flattens the exact execution order for dry-run summaries.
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
        let mut out = Vec::with_capacity(
            usize::from(self.take_owner.is_some())
                + self.dacl_commands.len()
                + usize::from(self.restore_owner.is_some()),
        );
        if let Some(cmd) = &self.take_owner {
            out.push(cmd.clone());
        }
        out.extend(self.dacl_commands.iter().cloned());
        if let Some(cmd) = &self.restore_owner {
            out.push(cmd.clone());
        }
        out
    }
}

fn sid_arg(sid: &str) -> String {
    format!("*{sid}")
}

fn make_cmd(path: &str, args: &[&str], summary: impl Into<String>) -> IcaclsCommand {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(path.to_string());
    full.extend(args.iter().map(|s| (*s).to_string()));
    IcaclsCommand {
        args: full,
        summary: summary.into(),
    }
}

fn push_cmd(out: &mut Vec<IcaclsCommand>, path: &str, args: &[&str], summary: impl Into<String>) {
    out.push(make_cmd(path, args, summary));
}

fn push_dacl_arg(args: &mut Vec<String>, flag: &str, value: impl Into<String>) {
    args.push(flag.to_string());
    args.push(value.into());
}

/// Standard NTFS permission suffixes granted to well-known SIDs for each
/// [`SystemDirKind`].
///
/// Returns an empty slice when `sid` does not receive a default ACE on `kind`
/// (for example `Authenticated Users` on `ProgramData`/`ProtectedSystemDir`,
/// or `ALL APPLICATION PACKAGES` / `ALL RESTRICTED APPLICATION PACKAGES` on
/// `Root`/`ProgramData`).
fn standard_grants_for_sid(kind: SystemDirKind, sid: &str) -> &'static [&'static str] {
    match (kind, sid) {
        (SystemDirKind::ProtectedSystemDir, TRUSTED_INSTALLER_SID) => &["(F)", "(CI)(IO)(F)"],
        (SystemDirKind::Root | SystemDirKind::ProgramData, SYSTEM_SID | ADMINISTRATORS_SID) => {
            &["(OI)(CI)(F)"]
        }
        (SystemDirKind::ProtectedSystemDir, SYSTEM_SID | ADMINISTRATORS_SID) => {
            &["(M)", "(OI)(CI)(IO)(F)"]
        }
        (SystemDirKind::ProgramData | SystemDirKind::ProtectedSystemDir, CREATOR_OWNER_SID) => {
            &["(OI)(CI)(IO)(F)"]
        }
        (SystemDirKind::Root, USERS_SID) => &["(OI)(CI)(RX)", "(CI)(AD)"],
        (SystemDirKind::ProgramData, USERS_SID) => &["(OI)(CI)(RX)", "(CI)(WD,AD,WEA,WA)"],
        (SystemDirKind::ProtectedSystemDir, USERS_SID) => &["(RX)", "(OI)(CI)(IO)(GR,GE)"],
        (SystemDirKind::Root, AUTHENTICATED_USERS_SID) => &["(OI)(CI)(IO)(M)", "(AD)"],
        (
            SystemDirKind::ProtectedSystemDir,
            ALL_APP_PACKAGES_SID | ALL_RESTRICTED_APP_PACKAGES_SID,
        ) => &["(RX)", "(OI)(CI)(IO)(GR,GE)"],
        _ => &[],
    }
}

fn push_grants(dacl_args: &mut Vec<String>, sid: &str, perms: &[&str]) {
    for perm in perms {
        push_dacl_arg(dacl_args, "/grant", format!("*{sid}:{perm}"));
    }
}

fn push_default_grants_for_null_dacl(
    dacl_args: &mut Vec<String>,
    steps: &mut Vec<String>,
    path: &str,
    kind: SystemDirKind,
) {
    // AppPackage SIDs are intentionally omitted on Root and ProgramData when
    // rebuilding a NULL DACL (only ProtectedSystemDir grants them by default).
    let (sids, step): (&[&str], String) = match kind {
        SystemDirKind::Root => (
            &[
                SYSTEM_SID,
                ADMINISTRATORS_SID,
                USERS_SID,
                AUTHENTICATED_USERS_SID,
            ],
            format!(
                "Restore standard Windows root DACL on {path} (SYSTEM, Administrators, Users, Authenticated Users)"
            ),
        ),
        SystemDirKind::ProgramData => (
            &[SYSTEM_SID, ADMINISTRATORS_SID, CREATOR_OWNER_SID, USERS_SID],
            format!(
                "Restore standard ProgramData DACL on {path} (SYSTEM, Administrators, CREATOR OWNER, Users)"
            ),
        ),
        SystemDirKind::ProtectedSystemDir => (
            &[
                TRUSTED_INSTALLER_SID,
                SYSTEM_SID,
                ADMINISTRATORS_SID,
                CREATOR_OWNER_SID,
                USERS_SID,
                ALL_APP_PACKAGES_SID,
                ALL_RESTRICTED_APP_PACKAGES_SID,
            ],
            format!("Restore standard protected system folder DACL on {path}"),
        ),
    };
    for &sid in sids {
        push_grants(dacl_args, sid, standard_grants_for_sid(kind, sid));
    }
    steps.push(step);
}

fn restore_owner_target<'a>(
    target: &'a SystemDirTarget,
    finding: &'a SystemAclFinding,
) -> (&'a str, &'a str) {
    if finding.untrusted_owner.is_none()
        && matches!(
            finding.current_owner.sid.as_str(),
            TRUSTED_INSTALLER_SID | SYSTEM_SID
        )
    {
        let display = if finding.current_owner.name.trim().is_empty() {
            finding.current_owner.sid.as_str()
        } else {
            finding.current_owner.name.as_str()
        };
        (finding.current_owner.sid.as_str(), display)
    } else {
        (target.default_owner_sid, target.default_owner_name)
    }
}

/// Build the structured, strictly non-recursive `icacls.exe` repair plan for
/// `target` given `finding`.
///
/// Key invariants:
/// - When DACL edits are needed and the folder is not already owned by
///   `BUILTIN\Administrators` (e.g. `TrustedInstaller`-owned protected folders
///   where `Administrators` holds only `(M)` without `WRITE_DAC`, or folders
///   owned by `SYSTEM` or an untrusted account), ownership is temporarily taken
///   as `*S-1-5-32-544` before any DACL command and restored afterward (both on
///   success and on mid-way DACL failure).
/// - Every offending SID that gets downgraded is stripped with `/remove:g`
///   *before* `/grant` re-adds its Windows-standard ACEs: `icacls /grant:r`
///   only replaces explicit ACEs with identical inheritance flags and would
///   leave behind e.g. `(OI)(CI)(F)` when granting `(RX)` or `(OI)(CI)(IO)(M)`.
/// - All `/remove:g` and `/grant` edits are batched into a single `icacls.exe`
///   invocation so Windows (`SetNamedSecurityInfoW`) only runs NTFS inheritance
///   propagation once instead of repeating it per ACE.
/// - Final ownership restoration is always the last command so elevated DACL
///   edits never lose owner-based `WRITE_DAC` mid-way.
pub fn build_repair_plan(
    target: &SystemDirTarget,
    finding: &SystemAclFinding,
) -> Result<RepairPlan, String> {
    let path = target.path.to_string_lossy().into_owned();
    let mut dacl_commands = Vec::new();

    if target.allow_inheritance_disable()
        && (finding.needs_inheritance_disable() || finding.null_dacl)
    {
        push_cmd(
            &mut dacl_commands,
            &path,
            &["/inheritance:d"],
            format!("Disable ACL inheritance on {path} (non-recursive)"),
        );
    }

    let mut dacl_args: Vec<String> = Vec::new();
    let mut dacl_steps: Vec<String> = Vec::new();

    if finding.null_dacl {
        push_default_grants_for_null_dacl(&mut dacl_args, &mut dacl_steps, &path, target.kind);
    } else {
        if finding.missing_system {
            push_grants(
                &mut dacl_args,
                SYSTEM_SID,
                standard_grants_for_sid(target.kind, SYSTEM_SID),
            );
            dacl_steps.push(format!("ensure SYSTEM access on {path}"));
        }
        if finding.missing_admins {
            push_grants(
                &mut dacl_args,
                ADMINISTRATORS_SID,
                standard_grants_for_sid(target.kind, ADMINISTRATORS_SID),
            );
            dacl_steps.push(format!("ensure Administrators access on {path}"));
        }

        for offending in &finding.offending_accounts {
            let sid = offending.account.sid.as_str();
            if !is_valid_numeric_sid(sid) {
                return Err(format!(
                    "Refusing to modify {}: unexpected SID format '{}'",
                    target.path.display(),
                    sid
                ));
            }
            let display = &offending.account.name;
            // Always strip every existing explicit allow ACE for this SID first
            // regardless of inheritance flags before adding standard grants.
            push_dacl_arg(&mut dacl_args, "/remove:g", sid_arg(sid));

            let standard = standard_grants_for_sid(target.kind, sid);
            let (grants, step): (&[&str], String) = match sid {
                USERS_SID => (
                    standard,
                    match target.kind {
                        SystemDirKind::Root => {
                            format!("reset {display} to Read & Execute + create-folder")
                        }
                        SystemDirKind::ProgramData => {
                            format!("reset {display} to standard ProgramData append access")
                        }
                        SystemDirKind::ProtectedSystemDir => {
                            format!("reset {display} to Read & Execute")
                        }
                    },
                ),
                AUTHENTICATED_USERS_SID => (
                    standard,
                    match target.kind {
                        SystemDirKind::Root => {
                            format!("reset {display} to inherit-only Modify + create-folder")
                        }
                        SystemDirKind::ProgramData | SystemDirKind::ProtectedSystemDir => {
                            format!("remove explicit grant for {display}")
                        }
                    },
                ),
                ALL_APP_PACKAGES_SID | ALL_RESTRICTED_APP_PACKAGES_SID => match target.kind {
                    SystemDirKind::ProtectedSystemDir => {
                        (standard, format!("reset {display} to Read & Execute"))
                    }
                    // On Root/ProgramData, AppPackage SIDs are not added on a NULL
                    // DACL rebuild, but an offending ACE is downgraded to *(RX).
                    SystemDirKind::Root | SystemDirKind::ProgramData => {
                        (&["(RX)"], format!("downgrade {display} to Read & Execute"))
                    }
                },
                _ if sid.starts_with(CAPABILITY_SID_PREFIX) => (
                    &["(RX)"],
                    format!("downgrade capability SID {display} to Read & Execute"),
                ),
                _ => (&[], format!("remove non-admin allow ACE for {display}")),
            };
            push_grants(&mut dacl_args, sid, grants);
            dacl_steps.push(step);
        }
    }

    if !dacl_args.is_empty() {
        let mut full = Vec::with_capacity(dacl_args.len() + 1);
        full.push(path.clone());
        full.extend(dacl_args);
        dacl_commands.push(IcaclsCommand {
            args: full,
            summary: format!("Update DACL on {path}: {}", dacl_steps.join("; ")),
        });
    }

    let has_dacl_edits = !dacl_commands.is_empty();
    let needs_temp_admin_owner = has_dacl_edits && finding.current_owner.sid != ADMINISTRATORS_SID;

    let take_owner = needs_temp_admin_owner.then(|| {
        make_cmd(
            &path,
            &["/setowner", &sid_arg(ADMINISTRATORS_SID)],
            format!(
                "Temporarily take ownership of {path} as Administrators for DACL repair (non-recursive)"
            ),
        )
    });

    let (restore_owner, expected_owner_sid, expected_owner_name) =
        if needs_temp_admin_owner || finding.untrusted_owner.is_some() {
            let (owner_sid, owner_name) = restore_owner_target(target, finding);
            let cmd = make_cmd(
                &path,
                &["/setowner", &sid_arg(owner_sid)],
                format!("Restore owner of {path} to {owner_name}"),
            );
            (
                Some(cmd),
                Some(owner_sid.to_string()),
                Some(owner_name.to_string()),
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

/// Build the ordered, strictly non-recursive `icacls.exe` repair command list
/// for `target` given `finding`.
pub fn build_repair_commands(
    target: &SystemDirTarget,
    finding: &SystemAclFinding,
) -> Result<Vec<IcaclsCommand>, String> {
    Ok(build_repair_plan(target, finding)?.commands())
}

fn format_backup_snapshot(target: &SystemDirTarget, finding: &SystemAclFinding) -> String {
    let mut lines = vec![
        "# WinMedic ACL backup before non-recursive repair".to_string(),
        format!("# Timestamp: {}", chrono::Local::now().to_rfc3339()),
        format!("# Path: {}", target.path.display()),
        format!(
            "# Previous owner: {} ({})",
            finding.current_owner.name, finding.current_owner.sid
        ),
    ];
    if finding.null_dacl {
        lines.push("# Previous DACL: NULL (everyone full control)".to_string());
    } else if !finding.offending_accounts.is_empty() {
        let names: Vec<String> = finding
            .offending_accounts
            .iter()
            .map(|a| format!("{} ({})", a.account.name, a.account.sid))
            .collect();
        lines.push(format!("# Offending accounts: {}", names.join(", ")));
    }
    if let Some(sddl) = &finding.sddl {
        lines.push(String::new());
        lines.push(format!("SDDL={sddl}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn build_issue(target: &SystemDirTarget, finding: &SystemAclFinding) -> Issue {
    let path_display = target.path.display();
    let title = format!("{} permissions allow non-admin modification", target.label);

    let mut summary_parts = Vec::new();
    if let Some(owner) = &finding.untrusted_owner {
        summary_parts.push(format!(
            "owned by {} instead of {}",
            owner.name, target.default_owner_name
        ));
    }
    if finding.null_dacl {
        summary_parts.push("has a NULL DACL (grants full control to everyone)".to_string());
    } else if !finding.offending_accounts.is_empty() {
        let names: Vec<&str> = finding
            .offending_accounts
            .iter()
            .map(|a| a.account.name.as_str())
            .collect();
        summary_parts.push(format!(
            "grants overly broad permissions to {}",
            names.join(", ")
        ));
    }

    let description = format!(
        "{path_display} is {}. On standard Windows, only Administrators, SYSTEM, and TrustedInstaller can modify this folder's ownership or permissions. Overly broad rights here create a local privilege-escalation risk, can break Windows Update or Store apps, and stop WinMedic from auto-relaunching elevated after updates or registering its background task.",
        summary_parts.join(" and ")
    );

    let mut details = vec![format!("Path: {path_display}")];
    if let Some(owner) = &finding.untrusted_owner {
        details.push(format!(
            "Owner: {} ({}) — expected {}",
            owner.name, owner.sid, target.default_owner_name
        ));
    }
    if finding.null_dacl {
        details
            .push("DACL: NULL (missing permission list — everyone has full control)".to_string());
    }
    for acc in &finding.offending_accounts {
        let source = match (acc.has_explicit, acc.has_inherited) {
            (true, true) => "explicit + inherited",
            (true, false) => "explicit",
            (false, true) => "inherited",
            (false, false) => "present",
        };
        details.push(format!(
            "Over-privileged non-admin ACE: {} ({}, {source})",
            acc.account.name, acc.account.sid
        ));
    }

    let mut steps = vec![format!(
        "Save a backup of the current SDDL for {path_display} in the WinMedic backup folder"
    )];
    if let Ok(cmds) = build_repair_commands(target, finding) {
        for cmd in cmds {
            steps.push(cmd.summary);
        }
    }
    steps.push(format!(
        "Re-read {path_display} permissions and verify only trusted Windows accounts can modify it"
    ));

    let mut issue = Issue::new(
        target.issue_id,
        "tweaks",
        title,
        "Tweaks & Policies",
        Severity::Warning,
        RiskScore::High,
        description,
        details.join("\n"),
        format!(
            "Back up the current ACL and restore standard Windows permissions on {path_display} (non-recursive)"
        ),
        steps,
    )
    .with_repair_phase(RepairPhase::PoliciesAndServices)
    .with_benefit(RepairBenefit::WindowsParts);
    // High-risk ACL changes always start unticked so the user explicitly opts in.
    issue.is_selected = false;
    issue
}

pub(crate) fn handles_issue(issue_id: &str) -> bool {
    issue_id.starts_with(SYSTEM_ACL_ID_PREFIX)
}

async fn inspect_async(
    inspector: Arc<dyn AclInspector>,
    path: PathBuf,
) -> Result<DirSecurity, String> {
    tokio::task::spawn_blocking(move || inspector.inspect_dir(&path))
        .await
        .map_err(|e| format!("ACL inspection task failed: {e}"))?
}

/// Scan critical Windows directories for broken ownership or overly broad
/// non-admin permissions.
pub(crate) async fn scan(
    inspector: &Arc<dyn AclInspector>,
    windows_root: &Path,
    not_checked: &Unchecked,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut any_unchecked = false;

    for target in system_dir_targets(windows_root) {
        let sec = match inspect_async(Arc::clone(inspector), target.path.clone()).await {
            Ok(s) => s,
            Err(_) => {
                any_unchecked = true;
                continue;
            }
        };
        match evaluate_dir_security(&target, &sec) {
            Ok(Some(finding)) => issues.push(build_issue(&target, &finding)),
            Ok(None) => {}
            Err(_) => any_unchecked = true,
        }
    }

    if any_unchecked {
        not_checked.push(SYSTEM_ACLS_NOT_CHECKED);
    }
    issues
}

async fn run_icacls_command(runner: &dyn CommandRunner, cmd: &IcaclsCommand) -> Result<(), String> {
    let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
    let out = runner
        .run("icacls.exe", &arg_refs, ICACLS_TIMEOUT)
        .await
        .map_err(|e| format!("icacls.exe failed while trying to {} ({e})", cmd.summary))?;
    if !out.success {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        let code = out
            .exit_code
            .map_or_else(|| "unknown".to_string(), |c| c.to_string());
        return Err(format!(
            "icacls.exe exited {code} while trying to {} ({detail})",
            cmd.summary
        ));
    }
    Ok(())
}

/// Back up the current ACL snapshot, apply strictly non-recursive `icacls.exe`
/// repairs (with temporary Administrators ownership and guaranteed restoration
/// when editing DACLs on non-Admin-owned folders), and re-inspect the directory
/// to verify the fix succeeded.
pub(crate) async fn fix(
    issue_id: &str,
    runner: &dyn CommandRunner,
    _config: &ModuleConfig,
    backup_dir: &Path,
    windows_root: &Path,
    inspector: &Arc<dyn AclInspector>,
) -> Result<String, String> {
    let Some(target) = system_dir_targets(windows_root)
        .into_iter()
        .find(|t| t.issue_id == issue_id)
    else {
        return Err(format!("Unknown system folder ACL issue id: {issue_id}"));
    };

    let sec = inspect_async(Arc::clone(inspector), target.path.clone())
        .await
        .map_err(|e| {
            format!(
                "Could not read permissions of {} ({e}). Nothing was changed.",
                target.path.display()
            )
        })?;
    let finding = match evaluate_dir_security(&target, &sec)? {
        Some(f) => f,
        None => {
            return Ok(format!(
                "{} already has standard Windows permissions - nothing to change.",
                target.path.display()
            ));
        }
    };

    let plan = build_repair_plan(&target, &finding)?;
    if plan.is_empty() {
        return Ok(format!(
            "{} requires no permission changes.",
            target.path.display()
        ));
    }

    // Always back up and anchor the current SDDL snapshot before touching a system ACL.
    if finding.sddl.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(format!(
            "Aborted: could not read the current SDDL permissions of {}. Nothing was changed.",
            target.path.display()
        ));
    }
    let snapshot = format_backup_snapshot(&target, &finding);
    let backup_dir_owned = backup_dir.to_path_buf();
    let target_path = target.path.clone();
    let slug = target.slug;
    let description = format!("Before repairing {} permissions", target.label);
    let backup_record = tokio::task::spawn_blocking(move || {
        RegBackupManager::with_dir(backup_dir_owned).save_folder_permissions_backup(
            &target_path,
            slug,
            &description,
            &snapshot,
        )
    })
    .await
    .map_err(|e| format!("ACL backup task failed: {e}"))?
    .map_err(|e| {
        format!(
            "Aborted: could not back up the current permissions of {} ({e}). Nothing was changed.",
            target.path.display()
        )
    })?;
    let backup_path = PathBuf::from(&backup_record.file_path);

    let mut took_temp_ownership = false;
    if let Some(take_cmd) = &plan.take_owner {
        run_icacls_command(runner, take_cmd)
            .await
            .map_err(|e| format!("{e}. Backup saved at {}.", backup_path.display()))?;
        took_temp_ownership = true;
    }

    let mut dacl_error: Option<String> = None;
    for cmd in &plan.dacl_commands {
        if let Err(err) = run_icacls_command(runner, cmd).await {
            dacl_error = Some(err);
            break;
        }
    }

    if let Some(err) = dacl_error {
        if took_temp_ownership && let Some(restore_cmd) = &plan.restore_owner {
            return match run_icacls_command(runner, restore_cmd).await {
                Ok(()) => Err(format!(
                    "{err}. Ownership was restored ({}). Backup saved at {}.",
                    restore_cmd.summary,
                    backup_path.display()
                )),
                Err(restore_err) => Err(format!(
                    "{err}. Also failed to restore ownership: {restore_err}. Backup saved at {}.",
                    backup_path.display()
                )),
            };
        }
        return Err(format!("{err}. Backup saved at {}.", backup_path.display()));
    }

    if let Some(restore_cmd) = &plan.restore_owner {
        run_icacls_command(runner, restore_cmd)
            .await
            .map_err(|e| format!("{e}. Backup saved at {}.", backup_path.display()))?;
    }

    let after = inspect_async(Arc::clone(inspector), target.path.clone())
        .await
        .map_err(|e| {
            format!(
                "Applied permission changes to {}, but could not re-read permissions to verify ({e}). Backup saved at {}.",
                target.path.display(),
                backup_path.display()
            )
        })?;
    if let Some(remaining) = evaluate_dir_security(&target, &after)? {
        let mut left = Vec::new();
        if let Some(owner) = remaining.untrusted_owner {
            left.push(format!("owner is still {}", owner.name));
        }
        if remaining.null_dacl {
            left.push("DACL is still NULL".to_string());
        }
        for acc in remaining.offending_accounts {
            left.push(format!(
                "{} still has write/change rights",
                acc.account.name
            ));
        }
        return Err(format!(
            "Permissions on {} are still too broad after repair ({}). Backup saved at {}.",
            target.path.display(),
            left.join("; "),
            backup_path.display()
        ));
    }
    if let Some(expected_sid) = &plan.expected_owner_sid {
        let actual_owner = after.owner.as_ref();
        let owner_matches = actual_owner.is_some_and(|o| o.sid.eq_ignore_ascii_case(expected_sid));
        if !owner_matches {
            let actual_desc = actual_owner.map_or_else(
                || "unknown".to_string(),
                |o| format!("{} ({})", o.name, o.sid),
            );
            let expected_desc = plan
                .expected_owner_name
                .as_deref()
                .unwrap_or(expected_sid.as_str());
            return Err(format!(
                "Ownership of {} was not restored to {} (current owner: {}). Backup saved at {}.",
                target.path.display(),
                expected_desc,
                actual_desc,
                backup_path.display()
            ));
        }
    }

    Ok(format!(
        "Restored standard non-recursive permissions on {} (backup: {}).",
        target.path.display(),
        backup_path.display()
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

    const FULL_CONTROL: u32 = 0x001F_01FF;
    const MODIFY: u32 = 0x0013_01BF;
    const READ_EXEC: u32 = 0x0012_00A9;
    const GENERIC_READ_EXEC: u32 = 0xA000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const APPEND_DATA: u32 = 0x0004;
    const PROGRAMDATA_USERS_CREATE: u32 = 0x0002 | 0x0004 | 0x0010 | 0x0100;
    const CAPABILITY_READ: u32 = 0x0010_00A1;
    const WIN11_CAP_SID: &str = "S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176";

    fn acct(sid: &str, name: &str) -> Account {
        Account {
            sid: sid.into(),
            name: name.into(),
        }
    }

    fn dg(sid: &str, name: &str, mask: u32, inherit_only: bool, inherited: bool) -> DirGrant {
        DirGrant {
            grant: Grant {
                account: acct(sid, name),
                mask,
                inherit_only,
            },
            inherited,
        }
    }

    fn sec(
        owner: &str,
        owner_name: &str,
        grants: Option<Vec<DirGrant>>,
        sddl: &str,
    ) -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(owner, owner_name)),
            grants,
            sddl: Some(sddl.into()),
        }
    }

    fn healthy_root() -> DirSecurity {
        sec(
            TRUSTED_INSTALLER_SID,
            r"NT SERVICE\TrustedInstaller",
            Some(vec![
                dg(SYSTEM_SID, "SYSTEM", FULL_CONTROL, false, false),
                dg(
                    ADMINISTRATORS_SID,
                    "Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, "Users", READ_EXEC, false, false),
                dg(USERS_SID, "Users", APPEND_DATA, false, false),
                dg(
                    AUTHENTICATED_USERS_SID,
                    "Authenticated Users",
                    MODIFY,
                    true,
                    false,
                ),
                dg(
                    AUTHENTICATED_USERS_SID,
                    "Authenticated Users",
                    APPEND_DATA,
                    false,
                    false,
                ),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, CAPABILITY_READ, false, false),
            ]),
            "O:TI-HEALTHYD:(A;OICI;FA;;;SY)",
        )
    }

    fn healthy_protected() -> DirSecurity {
        sec(
            TRUSTED_INSTALLER_SID,
            r"NT SERVICE\TrustedInstaller",
            Some(vec![
                dg(CREATOR_OWNER_SID, "CREATOR OWNER", GENERIC_ALL, true, false),
                dg(SYSTEM_SID, "SYSTEM", MODIFY, false, false),
                dg(SYSTEM_SID, "SYSTEM", GENERIC_ALL, true, false),
                dg(ADMINISTRATORS_SID, "Administrators", MODIFY, false, false),
                dg(
                    ADMINISTRATORS_SID,
                    "Administrators",
                    GENERIC_ALL,
                    true,
                    false,
                ),
                dg(
                    TRUSTED_INSTALLER_SID,
                    "TrustedInstaller",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    TRUSTED_INSTALLER_SID,
                    "TrustedInstaller",
                    GENERIC_ALL,
                    true,
                    false,
                ),
                dg(USERS_SID, "Users", READ_EXEC, false, false),
                dg(USERS_SID, "Users", GENERIC_READ_EXEC, true, false),
                dg(
                    ALL_APP_PACKAGES_SID,
                    "ALL APPLICATION PACKAGES",
                    READ_EXEC,
                    false,
                    false,
                ),
                dg(
                    ALL_RESTRICTED_APP_PACKAGES_SID,
                    "ALL RESTRICTED APP PACKAGES",
                    READ_EXEC,
                    false,
                    false,
                ),
            ]),
            &format!("O:{TRUSTED_INSTALLER_SID}D:(A;OICI;FA;;;SY)"),
        )
    }

    fn healthy_program_data() -> DirSecurity {
        sec(
            SYSTEM_SID,
            "SYSTEM",
            Some(vec![
                dg(CREATOR_OWNER_SID, "CREATOR OWNER", GENERIC_ALL, true, false),
                dg(SYSTEM_SID, "SYSTEM", FULL_CONTROL, false, false),
                dg(
                    ADMINISTRATORS_SID,
                    "Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, "Users", READ_EXEC, false, false),
                dg(USERS_SID, "Users", PROGRAMDATA_USERS_CREATE, false, false),
            ]),
            "O:SY-PROGRAMDATAD:(A;OICI;FA;;;SY)",
        )
    }

    fn broken_root() -> DirSecurity {
        sec(
            "S-1-5-21-2091588756-853301966-1173766114-1001",
            r"DESKTOP-416752K\AMMAR-PC",
            Some(vec![
                dg(
                    AUTHENTICATED_USERS_SID,
                    "Authenticated Users",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(SYSTEM_SID, "SYSTEM", FULL_CONTROL, false, false),
                dg(
                    ADMINISTRATORS_SID,
                    "Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, "Users", FULL_CONTROL, false, false),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, FULL_CONTROL, false, false),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, CAPABILITY_READ, false, false),
            ]),
            "O:S-1-5-21-2091588756-853301966-1173766114-1001D:(A;OICI;FA;;;AU)(A;OICI;FA;;;BU)",
        )
    }

    struct SeqInspector(Mutex<HashMap<String, Vec<Result<DirSecurity, String>>>>);

    impl SeqInspector {
        fn new(entries: Vec<(&str, Vec<Result<DirSecurity, String>>)>) -> Self {
            Self(Mutex::new(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v))
                    .collect(),
            ))
        }

        fn healthy_all_with(
            override_path: &str,
            val: Result<DirSecurity, String>,
        ) -> Arc<dyn AclInspector> {
            let mut m = HashMap::new();
            for (p, s) in [
                (r"C:\", healthy_root()),
                (r"C:\Windows", healthy_protected()),
                (r"C:\Windows\System32", healthy_protected()),
                (r"C:\Program Files", healthy_protected()),
                (r"C:\Program Files (x86)", healthy_protected()),
                (r"C:\ProgramData", healthy_program_data()),
            ] {
                m.insert(p.to_ascii_lowercase(), vec![Ok(s)]);
            }
            if !override_path.is_empty() {
                m.insert(override_path.to_ascii_lowercase(), vec![val]);
            }
            Arc::new(Self(Mutex::new(m)))
        }
    }

    impl AclInspector for SeqInspector {
        fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String> {
            let mut map = self.0.lock().unwrap();
            let q = map
                .get_mut(&path.to_string_lossy().to_ascii_lowercase())
                .ok_or_else(|| format!("unexpected {}", path.display()))?;
            if q.len() > 1 {
                q.remove(0)
            } else {
                q[0].clone()
            }
        }
    }

    fn target_for(id: &str) -> SystemDirTarget {
        system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == id)
            .unwrap()
    }

    #[tokio::test]
    async fn scan_covers_healthy_optional_missing_broken_root_and_read_error() {
        let win = Path::new(r"C:\Windows");
        for (case, ov_path, ov_val, expect_id, expect_note) in [
            ("healthy", "", Ok(healthy_root()), None, None),
            (
                "missing_x86",
                r"C:\Program Files (x86)",
                Ok(DirSecurity::missing()),
                None,
                None,
            ),
            (
                "broken_root",
                r"C:\",
                Ok(broken_root()),
                Some(SYSTEM_ACL_ROOT_ID),
                None,
            ),
            (
                "read_denied",
                r"C:\",
                Err("Access is denied".into()),
                None,
                Some(SYSTEM_ACLS_NOT_CHECKED),
            ),
        ] {
            let nc = Unchecked::default();
            let issues = scan(&SeqInspector::healthy_all_with(ov_path, ov_val), win, &nc).await;
            match expect_id {
                Some(id) => {
                    assert_eq!(issues.len(), 1, "{case}");
                    let i = &issues[0];
                    assert_eq!(
                        (i.id.as_str(), i.risk_score, i.is_selected),
                        (id, RiskScore::High, false)
                    );
                    assert!(
                        i.technical_details.contains(USERS_SID)
                            && i.technical_details.contains(AUTHENTICATED_USERS_SID)
                            && i.technical_details.contains(WIN11_CAP_SID)
                    );
                }
                None => assert!(issues.is_empty(), "{case}: {issues:?}"),
            }
            assert_eq!(
                nc.notes(),
                expect_note.into_iter().collect::<Vec<_>>(),
                "{case}"
            );
        }
    }

    #[test]
    fn repair_plan_invariants_non_recursive_remove_before_grant_and_null_dacl() {
        let root = target_for(SYSTEM_ACL_ROOT_ID);
        let finding = evaluate_dir_security(&root, &broken_root())
            .unwrap()
            .unwrap();
        let cmds = build_repair_commands(&root, &finding).unwrap();
        assert_eq!(cmds.len(), 3);
        assert!(
            cmds.iter().all(
                |c| !c.args.iter().any(|a| a.eq_ignore_ascii_case("/T")) && c.args[0] == r"C:\"
            )
        );
        assert_eq!(
            cmds[0].args,
            vec![r"C:\", "/setowner", &format!("*{ADMINISTRATORS_SID}")]
        );
        assert_eq!(
            cmds[2].args,
            vec![r"C:\", "/setowner", &format!("*{TRUSTED_INSTALLER_SID}")]
        );
        for (sid, grant) in [
            (WIN11_CAP_SID, format!("*{WIN11_CAP_SID}:(RX)")),
            (USERS_SID, format!("*{USERS_SID}:(OI)(CI)(RX)")),
            (
                AUTHENTICATED_USERS_SID,
                format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(IO)(M)"),
            ),
        ] {
            let rm = cmds[1]
                .args
                .windows(2)
                .position(|w| w[0] == "/remove:g" && w[1] == format!("*{sid}"))
                .unwrap();
            let gr = cmds[1]
                .args
                .windows(2)
                .position(|w| w[0] == "/grant" && w[1] == grant)
                .unwrap();
            assert!(rm < gr, "{sid}");
        }

        // Inherited bad ACE on protected dir disables inheritance.
        let pf = target_for(SYSTEM_ACL_PROGRAM_FILES_ID);
        let mut pf_sec = healthy_protected();
        pf_sec
            .grants
            .as_mut()
            .unwrap()
            .push(dg(USERS_SID, "Users", FULL_CONTROL, false, true));
        let pf_finding = evaluate_dir_security(&pf, &pf_sec).unwrap().unwrap();
        let pf_cmds = build_repair_commands(&pf, &pf_finding).unwrap();
        assert!(
            pf_finding.needs_inheritance_disable()
                && pf_cmds.len() == 4
                && pf_cmds[1].args[1] == "/inheritance:d"
        );

        // ProgramData keeps standard append grant and restores SYSTEM owner.
        let pd = target_for(SYSTEM_ACL_PROGRAM_DATA_ID);
        let mut pd_sec = healthy_program_data();
        pd_sec.owner = Some(acct("S-1-5-21-1-2-3-1001", r"PC\User"));
        pd_sec
            .grants
            .as_mut()
            .unwrap()
            .push(dg(USERS_SID, "Users", FULL_CONTROL, false, false));
        let pd_cmds =
            build_repair_commands(&pd, &evaluate_dir_security(&pd, &pd_sec).unwrap().unwrap())
                .unwrap();
        assert!(
            pd_cmds[1]
                .args
                .windows(2)
                .any(|w| w[0] == "/grant" && w[1] == format!("*{USERS_SID}:(CI)(WD,AD,WEA,WA)"))
        );
        assert_eq!(pd_cmds.last().unwrap().args[2], format!("*{SYSTEM_SID}"));

        // Null DACL restores full default DACL; malformed SID is rejected.
        let win = target_for(SYSTEM_ACL_WINDOWS_ID);
        let null_sec = sec(TRUSTED_INSTALLER_SID, "TI", None, "O:TI-NULL");
        let null_f = evaluate_dir_security(&win, &null_sec).unwrap().unwrap();
        assert!(null_f.null_dacl && build_repair_commands(&win, &null_f).unwrap().len() == 4);

        let mut bad_sid = healthy_root();
        bad_sid.grants.as_mut().unwrap().push(dg(
            "NOT-A-SID;calc.exe",
            "Bad",
            FULL_CONTROL,
            false,
            false,
        ));
        assert!(
            build_repair_commands(
                &root,
                &evaluate_dir_security(&root, &bad_sid).unwrap().unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn repair_plan_ownership_handover_matrix() {
        let with_bad_users = |mut s: DirSecurity, inherited: bool| {
            s.grants
                .as_mut()
                .unwrap()
                .push(dg(USERS_SID, "Users", FULL_CONTROL, false, inherited));
            s
        };
        let without_admins = |mut s: DirSecurity| {
            s.grants
                .as_mut()
                .unwrap()
                .retain(|e| e.grant.account.sid != ADMINISTRATORS_SID);
            s
        };
        let with_owner = |mut s: DirSecurity, sid: &str, name: &str| {
            s.owner = Some(acct(sid, name));
            s
        };

        let ti_bad = with_bad_users(healthy_protected(), false);
        let cases = [
            (
                "ti_bad",
                SYSTEM_ACL_WINDOWS_ID,
                ti_bad.clone(),
                true,
                1,
                Some(TRUSTED_INSTALLER_SID),
            ),
            (
                "ti_no_admins",
                SYSTEM_ACL_PROGRAM_FILES_ID,
                without_admins(ti_bad.clone()),
                true,
                1,
                Some(TRUSTED_INSTALLER_SID),
            ),
            (
                "sys_owned_protected",
                SYSTEM_ACL_WINDOWS_ID,
                with_owner(ti_bad.clone(), SYSTEM_SID, "SYSTEM"),
                true,
                1,
                Some(SYSTEM_SID),
            ),
            (
                "sys_program_data",
                SYSTEM_ACL_PROGRAM_DATA_ID,
                with_bad_users(healthy_program_data(), false),
                true,
                1,
                Some(SYSTEM_SID),
            ),
            (
                "admin_owned_protected",
                SYSTEM_ACL_WINDOWS_ID,
                with_owner(ti_bad, ADMINISTRATORS_SID, "Admins"),
                false,
                1,
                None,
            ),
            (
                "untrusted_owner_only",
                SYSTEM_ACL_ROOT_ID,
                with_owner(healthy_root(), "S-1-5-21-1-2-3-1001", "User"),
                false,
                0,
                Some(TRUSTED_INSTALLER_SID),
            ),
            (
                "untrusted_no_admins",
                SYSTEM_ACL_PROGRAM_DATA_ID,
                without_admins(with_owner(
                    healthy_program_data(),
                    "S-1-5-21-1-2-3-1001",
                    "User",
                )),
                true,
                1,
                Some(SYSTEM_SID),
            ),
        ];

        for (case, id, s, take, dacl_n, restore_sid) in cases {
            let target = target_for(id);
            let plan = build_repair_plan(
                &target,
                &evaluate_dir_security(&target, &s).unwrap().unwrap(),
            )
            .unwrap();
            assert_eq!(plan.take_owner.is_some(), take, "{case}");
            assert_eq!(plan.dacl_commands.len(), dacl_n, "{case}");
            assert_eq!(plan.expected_owner_sid.as_deref(), restore_sid, "{case}");
            let flat = plan.commands();
            assert!(
                flat.iter()
                    .all(|c| !c.args.iter().any(|a| a.eq_ignore_ascii_case("/T"))),
                "{case}"
            );
            assert_eq!(
                build_issue(
                    &target,
                    &evaluate_dir_security(&target, &s).unwrap().unwrap()
                )
                .fix_steps
                .len(),
                flat.len() + 2,
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn fix_backs_up_sddl_enforces_pre_guards_and_verifies_owner_and_dacl() {
        let tmp = TempDir::new("system_acl_fix");
        let bak = tmp.path().join("backups");
        let win = Path::new(r"C:\Windows");
        let cfg = ModuleConfig::default();

        // Happy path: FolderPermissions backup created, non-recursive icacls only.
        let insp: Arc<dyn AclInspector> = Arc::new(SeqInspector::new(vec![(
            r"C:\",
            vec![Ok(broken_root()), Ok(healthy_root())],
        )]));
        let runner = MockCommandRunner::with_default_success();
        fix(SYSTEM_ACL_ROOT_ID, &runner, &cfg, &bak, win, &insp)
            .await
            .unwrap();
        let mgr = RegBackupManager::with_dir(bak);
        let recs = mgr.list_backups();
        assert_eq!(recs.len(), 1);
        assert_eq!(
            (recs[0].kind, recs[0].key_path.as_str()),
            (
                crate::safety::reg_backup::BackupKind::FolderPermissions,
                r"C:\"
            )
        );
        assert_eq!(
            mgr.inspect_backups().unwrap()[0].integrity_status,
            crate::safety::reg_backup::BackupIntegrityStatus::Verified
        );
        assert!(
            runner
                .executed()
                .iter()
                .all(|c| c.starts_with("icacls.exe ") && !c.contains(" /T") && !c.contains(" /t"))
        );

        // Guards: sticky ACL, reparse point, blocked backup dir, missing SDDL, unrestored admin owner.
        let mut reparse = broken_root();
        reparse.is_reparse_point = true;
        let mut no_sddl = broken_root();
        no_sddl.sddl = None;
        let bad_bak_dir = tmp.path().join("not_a_dir");
        std::fs::write(&bad_bak_dir, b"x").unwrap();

        for (case, id, path, seq, bak_dir, expect_cmds) in [
            (
                "sticky_acl",
                SYSTEM_ACL_ROOT_ID,
                r"C:\",
                vec![Ok(broken_root()), Ok(broken_root())],
                tmp.path().join("b1"),
                true,
            ),
            (
                "reparse_refused",
                SYSTEM_ACL_ROOT_ID,
                r"C:\",
                vec![Ok(reparse)],
                tmp.path().join("b2"),
                false,
            ),
            (
                "backup_fail_aborts",
                SYSTEM_ACL_ROOT_ID,
                r"C:\",
                vec![Ok(broken_root())],
                bad_bak_dir,
                false,
            ),
            (
                "missing_sddl_aborts",
                SYSTEM_ACL_ROOT_ID,
                r"C:\",
                vec![Ok(no_sddl)],
                tmp.path().join("b3"),
                false,
            ),
            (
                "unrestored_admin_owner",
                SYSTEM_ACL_WINDOWS_ID,
                r"C:\Windows",
                {
                    let mut b = healthy_protected();
                    b.grants.as_mut().unwrap().push(dg(
                        USERS_SID,
                        "Users",
                        FULL_CONTROL,
                        false,
                        false,
                    ));
                    let mut a = healthy_protected();
                    a.owner = Some(acct(ADMINISTRATORS_SID, "Admins"));
                    vec![Ok(b), Ok(a)]
                },
                tmp.path().join("b4"),
                true,
            ),
        ] {
            let i: Arc<dyn AclInspector> = Arc::new(SeqInspector::new(vec![(path, seq)]));
            let r = MockCommandRunner::with_default_success();
            assert!(
                fix(id, &r, &cfg, &bak_dir, win, &i).await.is_err(),
                "{case}"
            );
            assert_eq!(
                !r.executed().is_empty(),
                expect_cmds,
                "{case}: {:?}",
                r.executed()
            );
        }
    }

    #[tokio::test]
    async fn fix_restores_owner_when_midway_dacl_command_fails() {
        let take_cmd = format!(r"icacls.exe C:\Program Files /setowner *{ADMINISTRATORS_SID}");
        let restore_cmd =
            format!(r"icacls.exe C:\Program Files /setowner *{TRUSTED_INSTALLER_SID}");
        let mut broken_pf = healthy_protected();
        broken_pf
            .grants
            .as_mut()
            .unwrap()
            .push(dg(USERS_SID, "Users", FULL_CONTROL, false, true));

        for (case, mode, count, expect_restore) in [
            ("take_owner_exit5", 0, 1usize, false),
            ("inheritance_exit5", 1, 3usize, true),
            ("dacl_exit5", 2, 4usize, true),
            ("dacl_spawn_err", 3, 4usize, true),
            ("inheritance_and_restore_exit5", 4, 3usize, true),
        ] {
            let tmp = TempDir::new(case);
            let insp: Arc<dyn AclInspector> = Arc::new(SeqInspector::new(vec![(
                r"C:\Program Files",
                vec![Ok(broken_pf.clone())],
            )]));
            let r = MockCommandRunner::with_default_success();
            match mode {
                0 => r.add_response(
                    format!("/setowner *{ADMINISTRATORS_SID}"),
                    CmdOutput::failed(5, "denied"),
                ),
                1 => r.add_response("/inheritance:d", CmdOutput::failed(5, "denied")),
                2 => r.add_response("/remove:g", CmdOutput::failed(5, "denied")),
                3 => r.add_error("/remove:g", "spawn failed"),
                _ => {
                    r.add_response("/inheritance:d", CmdOutput::failed(5, "denied"));
                    r.add_response(
                        format!("/setowner *{TRUSTED_INSTALLER_SID}"),
                        CmdOutput::failed(5, "denied"),
                    );
                }
            }
            assert!(
                fix(
                    SYSTEM_ACL_PROGRAM_FILES_ID,
                    &r,
                    &ModuleConfig::default(),
                    &tmp.path().join("b"),
                    Path::new(r"C:\Windows"),
                    &insp
                )
                .await
                .is_err(),
                "{case}"
            );
            let ex = r.executed();
            assert_eq!(
                (ex.len(), ex[0].as_str()),
                (count, take_cmd.as_str()),
                "{case}: {ex:?}"
            );
            assert_eq!(
                ex.last().map(String::as_str) == Some(restore_cmd.as_str()),
                expect_restore,
                "{case}: {ex:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn win32_acl_inspector_reads_temp_dir_and_missing_path() {
        let tmp = TempDir::new("win32_acl_inspector");
        let insp = Win32AclInspector;
        let present = insp.inspect_dir(tmp.path()).unwrap();
        assert!(
            present.exists
                && present.is_dir
                && !present.is_reparse_point
                && present.grants.is_some()
        );
        assert!(is_valid_numeric_sid(&present.owner.unwrap().sid));
        let sddl = present.sddl.unwrap();
        assert!(sddl.contains("O:") && sddl.contains("D:"));
        assert!(
            !insp
                .inspect_dir(&tmp.path().join("missing"))
                .unwrap()
                .exists
        );
    }
}
