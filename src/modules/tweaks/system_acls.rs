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
            sid: sid.to_string(),
            name: name.to_string(),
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

    fn healthy_root() -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(TRUSTED_INSTALLER_SID, r"NT SERVICE\TrustedInstaller")),
            grants: Some(vec![
                dg(
                    SYSTEM_SID,
                    r"NT AUTHORITY\SYSTEM",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    ADMINISTRATORS_SID,
                    r"BUILTIN\Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, r"BUILTIN\Users", READ_EXEC, false, false),
                dg(USERS_SID, r"BUILTIN\Users", APPEND_DATA, false, false),
                dg(
                    AUTHENTICATED_USERS_SID,
                    r"NT AUTHORITY\Authenticated Users",
                    MODIFY,
                    true,
                    false,
                ),
                dg(
                    AUTHENTICATED_USERS_SID,
                    r"NT AUTHORITY\Authenticated Users",
                    APPEND_DATA,
                    false,
                    false,
                ),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, CAPABILITY_READ, false, false),
            ]),
            sddl: Some("O:TI-HEALTHY".to_string()),
        }
    }

    fn healthy_protected_system_dir() -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(TRUSTED_INSTALLER_SID, r"NT SERVICE\TrustedInstaller")),
            grants: Some(vec![
                dg(CREATOR_OWNER_SID, "CREATOR OWNER", GENERIC_ALL, true, false),
                dg(SYSTEM_SID, r"NT AUTHORITY\SYSTEM", MODIFY, false, false),
                dg(SYSTEM_SID, r"NT AUTHORITY\SYSTEM", GENERIC_ALL, true, false),
                dg(
                    ADMINISTRATORS_SID,
                    r"BUILTIN\Administrators",
                    MODIFY,
                    false,
                    false,
                ),
                dg(
                    ADMINISTRATORS_SID,
                    r"BUILTIN\Administrators",
                    GENERIC_ALL,
                    true,
                    false,
                ),
                dg(
                    TRUSTED_INSTALLER_SID,
                    r"NT SERVICE\TrustedInstaller",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    TRUSTED_INSTALLER_SID,
                    r"NT SERVICE\TrustedInstaller",
                    GENERIC_ALL,
                    true,
                    false,
                ),
                dg(USERS_SID, r"BUILTIN\Users", READ_EXEC, false, false),
                dg(USERS_SID, r"BUILTIN\Users", GENERIC_READ_EXEC, true, false),
                dg(
                    ALL_APP_PACKAGES_SID,
                    "ALL APPLICATION PACKAGES",
                    READ_EXEC,
                    false,
                    false,
                ),
                dg(
                    ALL_RESTRICTED_APP_PACKAGES_SID,
                    "ALL RESTRICTED APPLICATION PACKAGES",
                    READ_EXEC,
                    false,
                    false,
                ),
            ]),
            sddl: Some("O:TI-PROTECTED".to_string()),
        }
    }

    fn healthy_program_data() -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(SYSTEM_SID, r"NT AUTHORITY\SYSTEM")),
            grants: Some(vec![
                dg(CREATOR_OWNER_SID, "CREATOR OWNER", GENERIC_ALL, true, false),
                dg(
                    SYSTEM_SID,
                    r"NT AUTHORITY\SYSTEM",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    ADMINISTRATORS_SID,
                    r"BUILTIN\Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, r"BUILTIN\Users", READ_EXEC, false, false),
                dg(
                    USERS_SID,
                    r"BUILTIN\Users",
                    PROGRAMDATA_USERS_CREATE,
                    false,
                    false,
                ),
            ]),
            sddl: Some("O:SY-PROGRAMDATA".to_string()),
        }
    }

    fn broken_root_like_desktop() -> DirSecurity {
        DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(
                "S-1-5-21-2091588756-853301966-1173766114-1001",
                r"DESKTOP-416752K\AMMAR-PC",
            )),
            grants: Some(vec![
                dg(
                    AUTHENTICATED_USERS_SID,
                    r"NT AUTHORITY\Authenticated Users",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    SYSTEM_SID,
                    r"NT AUTHORITY\SYSTEM",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(
                    ADMINISTRATORS_SID,
                    r"BUILTIN\Administrators",
                    FULL_CONTROL,
                    false,
                    false,
                ),
                dg(USERS_SID, r"BUILTIN\Users", FULL_CONTROL, false, false),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, FULL_CONTROL, false, false),
                dg(WIN11_CAP_SID, WIN11_CAP_SID, CAPABILITY_READ, false, false),
            ]),
            sddl: Some(
                "O:S-1-5-21-2091588756-853301966-1173766114-1001D:(A;OICI;FA;;;AU)(A;OICI;FA;;;BU)"
                    .to_string(),
            ),
        }
    }

    struct SequenceInspector {
        responses: Mutex<HashMap<String, Vec<Result<DirSecurity, String>>>>,
    }

    impl SequenceInspector {
        fn new(entries: Vec<(&str, Vec<Result<DirSecurity, String>>)>) -> Self {
            let mut map = HashMap::new();
            for (path, seq) in entries {
                map.insert(path.to_ascii_lowercase(), seq);
            }
            Self {
                responses: Mutex::new(map),
            }
        }

        fn healthy_all() -> Self {
            Self::new(vec![
                (r"C:\", vec![Ok(healthy_root())]),
                (r"C:\Windows", vec![Ok(healthy_protected_system_dir())]),
                (
                    r"C:\Windows\System32",
                    vec![Ok(healthy_protected_system_dir())],
                ),
                (
                    r"C:\Program Files",
                    vec![Ok(healthy_protected_system_dir())],
                ),
                (
                    r"C:\Program Files (x86)",
                    vec![Ok(healthy_protected_system_dir())],
                ),
                (r"C:\ProgramData", vec![Ok(healthy_program_data())]),
            ])
        }
    }

    impl AclInspector for SequenceInspector {
        fn inspect_dir(&self, path: &Path) -> Result<DirSecurity, String> {
            let key = path.to_string_lossy().to_ascii_lowercase();
            let mut map = self.responses.lock().unwrap();
            let Some(queue) = map.get_mut(&key) else {
                return Err(format!("unexpected path in mock: {}", path.display()));
            };
            if queue.len() > 1 {
                queue.remove(0)
            } else {
                queue[0].clone()
            }
        }
    }

    #[tokio::test]
    async fn healthy_windows_11_folders_produce_zero_issues() {
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::healthy_all());
        let not_checked = Unchecked::default();
        let issues = scan(&inspector, Path::new(r"C:\Windows"), &not_checked).await;
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        assert!(
            not_checked.notes().is_empty(),
            "healthy folders should leave nothing unchecked"
        );
    }

    #[tokio::test]
    async fn missing_optional_program_files_x86_is_silently_skipped() {
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![
            (r"C:\", vec![Ok(healthy_root())]),
            (r"C:\Windows", vec![Ok(healthy_protected_system_dir())]),
            (
                r"C:\Windows\System32",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (
                r"C:\Program Files",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (r"C:\Program Files (x86)", vec![Ok(DirSecurity::missing())]),
            (r"C:\ProgramData", vec![Ok(healthy_program_data())]),
        ]));
        let not_checked = Unchecked::default();
        let issues = scan(&inspector, Path::new(r"C:\Windows"), &not_checked).await;
        assert!(issues.is_empty());
        assert!(not_checked.notes().is_empty());
    }

    #[tokio::test]
    async fn detects_broken_root_owner_and_all_three_full_control_sids() {
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![
            (r"C:\", vec![Ok(broken_root_like_desktop())]),
            (r"C:\Windows", vec![Ok(healthy_protected_system_dir())]),
            (
                r"C:\Windows\System32",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (
                r"C:\Program Files",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (
                r"C:\Program Files (x86)",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (r"C:\ProgramData", vec![Ok(healthy_program_data())]),
        ]));
        let not_checked = Unchecked::default();
        let issues = scan(&inspector, Path::new(r"C:\Windows"), &not_checked).await;
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.id, SYSTEM_ACL_ROOT_ID);
        assert_eq!(issue.risk_score, RiskScore::High);
        assert!(!issue.is_selected, "high-risk ACL fix must start unticked");
        assert!(issue.technical_details.contains("AMMAR-PC"));
        assert!(issue.technical_details.contains(USERS_SID));
        assert!(issue.technical_details.contains(AUTHENTICATED_USERS_SID));
        assert!(issue.technical_details.contains(WIN11_CAP_SID));
    }

    #[test]
    fn repair_plan_for_broken_root_is_non_recursive_and_transfers_owner_last() {
        let target = system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == SYSTEM_ACL_ROOT_ID)
            .unwrap();
        let finding = evaluate_dir_security(&target, &broken_root_like_desktop())
            .unwrap()
            .unwrap();
        let cmds = build_repair_commands(&target, &finding).unwrap();

        // Strictly non-recursive: never pass /T.
        for cmd in &cmds {
            assert!(
                !cmd.args.iter().any(|a| a.eq_ignore_ascii_case("/T")),
                "must never pass /T: {:?}",
                cmd.args
            );
            assert_eq!(cmd.args[0], r"C:\");
        }
        // Temporary Administrators ownership, one batched DACL call, then final /setowner.
        assert_eq!(
            cmds.len(),
            3,
            "expected temp /setowner + 1 DACL call + final /setowner: {cmds:?}"
        );
        assert_eq!(
            cmds[0].args,
            vec![r"C:\", "/setowner", &format!("*{ADMINISTRATORS_SID}")]
        );
        let dacl = &cmds[1].args;
        // Every downgraded SID must be stripped with /remove:g before /grant
        // so explicit ACEs with different inheritance flags (like (OI)(CI)(F))
        // are removed cleanly.
        for (sid, expected_grant) in [
            (WIN11_CAP_SID, format!("*{WIN11_CAP_SID}:(RX)")),
            (USERS_SID, format!("*{USERS_SID}:(OI)(CI)(RX)")),
            (
                AUTHENTICATED_USERS_SID,
                format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(IO)(M)"),
            ),
        ] {
            let remove_pos = dacl
                .windows(2)
                .position(|w| w[0] == "/remove:g" && w[1] == format!("*{sid}"))
                .unwrap_or_else(|| panic!("missing /remove:g *{sid} in {dacl:?}"));
            let grant_pos = dacl
                .windows(2)
                .position(|w| w[0] == "/grant" && w[1] == expected_grant)
                .unwrap_or_else(|| panic!("missing /grant {expected_grant} in {dacl:?}"));
            assert!(
                remove_pos < grant_pos,
                "/remove:g must precede /grant for {sid}: {dacl:?}"
            );
        }
        // Ownership restoration MUST be the final command.
        let last = cmds.last().unwrap();
        assert_eq!(
            last.args,
            vec![r"C:\", "/setowner", &format!("*{TRUSTED_INSTALLER_SID}")]
        );
    }

    #[test]
    fn repair_plan_disables_inheritance_when_protected_dir_inherits_bad_ace() {
        let target = system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == SYSTEM_ACL_PROGRAM_FILES_ID)
            .unwrap();
        let mut sec = healthy_protected_system_dir();
        sec.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            true,
        ));
        let finding = evaluate_dir_security(&target, &sec).unwrap().unwrap();
        assert!(finding.needs_inheritance_disable());

        let cmds = build_repair_commands(&target, &finding).unwrap();
        assert_eq!(cmds.len(), 4, "unexpected plan: {cmds:?}");
        assert_eq!(
            cmds[0].args,
            vec![
                r"C:\Program Files",
                "/setowner",
                &format!("*{ADMINISTRATORS_SID}")
            ]
        );
        assert_eq!(cmds[1].args, vec![r"C:\Program Files", "/inheritance:d"]);
        let dacl = &cmds[2].args;
        assert!(
            dacl.windows(2)
                .any(|w| w[0] == "/remove:g" && w[1] == format!("*{USERS_SID}"))
        );
        assert!(
            dacl.windows(2)
                .any(|w| w[0] == "/grant" && w[1] == format!("*{USERS_SID}:(RX)"))
        );
        assert_eq!(
            cmds[3].args,
            vec![
                r"C:\Program Files",
                "/setowner",
                &format!("*{TRUSTED_INSTALLER_SID}")
            ]
        );
    }

    #[test]
    fn repair_plan_for_program_data_preserves_standard_append_access_and_system_owner() {
        let target = system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == SYSTEM_ACL_PROGRAM_DATA_ID)
            .unwrap();
        let mut sec = healthy_program_data();
        sec.owner = Some(acct("S-1-5-21-1-2-3-1001", r"PC\User"));
        sec.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            false,
        ));

        let finding = evaluate_dir_security(&target, &sec).unwrap().unwrap();
        let cmds = build_repair_commands(&target, &finding).unwrap();
        assert_eq!(cmds.len(), 3, "unexpected plan: {cmds:?}");
        assert_eq!(
            cmds[0].args,
            vec![
                r"C:\ProgramData",
                "/setowner",
                &format!("*{ADMINISTRATORS_SID}")
            ]
        );
        assert!(
            cmds[1].args.windows(2).any(|w| {
                w[0] == "/grant" && w[1] == format!("*{USERS_SID}:(CI)(WD,AD,WEA,WA)")
            })
        );
        assert_eq!(
            cmds.last().unwrap().args,
            vec![r"C:\ProgramData", "/setowner", &format!("*{SYSTEM_SID}")]
        );
    }

    #[tokio::test]
    async fn fix_backs_up_sddl_runs_icacls_and_verifies_post_state() {
        let tmp = TempDir::new("system_acl_fix_ok");
        let backup_dir = tmp.path().join("backups");
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![(
            r"C:\",
            vec![Ok(broken_root_like_desktop()), Ok(healthy_root())],
        )]));

        let runner = MockCommandRunner::with_default_success();
        let msg = fix(
            SYSTEM_ACL_ROOT_ID,
            &runner,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await
        .expect("fix should succeed");
        assert!(msg.contains(r"C:\"), "{msg}");
        assert!(msg.contains("backup:"), "{msg}");

        let backups: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sddl.txt"))
            .collect();
        assert_eq!(backups.len(), 1);
        let content = std::fs::read_to_string(backups[0].path()).unwrap();
        assert!(content.contains("SDDL=O:S-1-5-21-2091588756-853301966-1173766114-1001"));

        let mgr = RegBackupManager::with_dir(backup_dir.clone());
        let records = mgr.list_backups();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].kind,
            crate::safety::reg_backup::BackupKind::FolderPermissions
        );
        assert_eq!(records[0].key_path, r"C:\");
        let inspected = mgr.inspect_backups().unwrap();
        assert_eq!(inspected.len(), 1);
        assert_eq!(
            inspected[0].integrity_status,
            crate::safety::reg_backup::BackupIntegrityStatus::Verified
        );

        let calls = runner.executed();
        assert!(!calls.is_empty());
        for call in &calls {
            assert!(call.starts_with("icacls.exe "), "{call}");
            assert!(!call.contains(" /T") && !call.contains(" /t"), "{call}");
        }
    }

    #[tokio::test]
    async fn fix_fails_if_post_verification_still_sees_broken_acl() {
        let tmp = TempDir::new("system_acl_fix_verify_fail");
        let backup_dir = tmp.path().join("backups");
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![(
            r"C:\",
            vec![
                Ok(broken_root_like_desktop()),
                Ok(broken_root_like_desktop()),
            ],
        )]));

        let runner = MockCommandRunner::with_default_success();
        let err = fix(
            SYSTEM_ACL_ROOT_ID,
            &runner,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await
        .unwrap_err();
        assert!(err.contains("still too broad"), "{err}");
        assert!(err.contains("Backup saved at"), "{err}");
    }

    #[tokio::test]
    async fn fix_refuses_reparse_point_without_calling_icacls() {
        let tmp = TempDir::new("system_acl_reparse");
        let backup_dir = tmp.path().join("backups");
        let mut sec = broken_root_like_desktop();
        sec.is_reparse_point = true;
        let inspector: Arc<dyn AclInspector> =
            Arc::new(SequenceInspector::new(vec![(r"C:\", vec![Ok(sec)])]));

        let runner = MockCommandRunner::with_default_success();
        let err = fix(
            SYSTEM_ACL_ROOT_ID,
            &runner,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await
        .unwrap_err();
        assert!(err.contains("symbolic link or junction"), "{err}");
        assert!(runner.executed().is_empty());
    }

    #[tokio::test]
    async fn scan_records_not_checked_when_folder_acl_cannot_be_read() {
        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![
            (r"C:\", vec![Err("Access is denied".to_string())]),
            (r"C:\Windows", vec![Ok(healthy_protected_system_dir())]),
            (
                r"C:\Windows\System32",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (
                r"C:\Program Files",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (
                r"C:\Program Files (x86)",
                vec![Ok(healthy_protected_system_dir())],
            ),
            (r"C:\ProgramData", vec![Ok(healthy_program_data())]),
        ]));
        let not_checked = Unchecked::default();
        let issues = scan(&inspector, Path::new(r"C:\Windows"), &not_checked).await;
        assert!(issues.is_empty());
        assert_eq!(not_checked.notes(), vec![SYSTEM_ACLS_NOT_CHECKED]);
    }

    #[test]
    fn null_dacl_is_detected_and_restores_full_default_dacl() {
        let target = system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == SYSTEM_ACL_WINDOWS_ID)
            .unwrap();
        let sec = DirSecurity {
            exists: true,
            is_dir: true,
            is_reparse_point: false,
            owner: Some(acct(TRUSTED_INSTALLER_SID, r"NT SERVICE\TrustedInstaller")),
            grants: None,
            sddl: Some("O:TI-NULL".to_string()),
        };
        let finding = evaluate_dir_security(&target, &sec).unwrap().unwrap();
        assert!(finding.null_dacl);
        let cmds = build_repair_commands(&target, &finding).unwrap();
        assert_eq!(cmds.len(), 4, "unexpected plan: {cmds:?}");
        assert_eq!(
            cmds[0].args,
            vec![
                r"C:\Windows",
                "/setowner",
                &format!("*{ADMINISTRATORS_SID}")
            ]
        );
        assert_eq!(cmds[1].args, vec![r"C:\Windows", "/inheritance:d"]);
        let dacl = &cmds[2].args;
        assert!(
            dacl.windows(2)
                .any(|w| { w[0] == "/grant" && w[1] == format!("*{TRUSTED_INSTALLER_SID}:(F)") })
        );
        assert!(
            dacl.windows(2)
                .any(|w| w[0] == "/grant" && w[1] == format!("*{USERS_SID}:(RX)"))
        );
        assert_eq!(
            cmds[3].args,
            vec![
                r"C:\Windows",
                "/setowner",
                &format!("*{TRUSTED_INSTALLER_SID}")
            ]
        );
    }

    #[test]
    fn malformed_sid_is_rejected_before_building_icacls_command() {
        let target = system_dir_targets(Path::new(r"C:\Windows"))
            .into_iter()
            .find(|t| t.issue_id == SYSTEM_ACL_ROOT_ID)
            .unwrap();
        let mut sec = healthy_root();
        sec.grants.as_mut().unwrap().push(dg(
            "NOT-A-SID;calc.exe",
            "BadAccount",
            FULL_CONTROL,
            false,
            false,
        ));
        let finding = evaluate_dir_security(&target, &sec).unwrap().unwrap();
        let err = build_repair_commands(&target, &finding).unwrap_err();
        assert!(err.contains("unexpected SID format"), "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn win32_acl_inspector_reads_temp_dir_owner_dacl_sddl_and_missing_path() {
        let tmp = TempDir::new("win32_acl_inspector");
        let inspector = Win32AclInspector;

        let present = inspector
            .inspect_dir(tmp.path())
            .expect("inspecting temp dir should succeed");
        assert!(present.exists);
        assert!(present.is_dir);
        assert!(!present.is_reparse_point);
        let owner = present.owner.expect("temp dir should have an owner");
        assert!(
            is_valid_numeric_sid(&owner.sid),
            "unexpected owner SID: {}",
            owner.sid
        );
        assert!(present.grants.is_some(), "temp dir should have a DACL");
        let sddl = present
            .sddl
            .expect("temp dir should produce an SDDL string");
        assert!(
            sddl.contains("O:") && sddl.contains("D:"),
            "unexpected SDDL: {sddl}"
        );

        let missing = inspector
            .inspect_dir(&tmp.path().join("does_not_exist"))
            .expect("missing path should return Ok(missing)");
        assert!(!missing.exists);
    }

    #[tokio::test]
    async fn fix_aborts_before_icacls_when_backup_fails() {
        let tmp = TempDir::new("system_acl_backup_fail");
        // Put a regular file where backup_dir is expected so creating the backup folder fails.
        let bad_backup_dir = tmp.path().join("not_a_dir");
        std::fs::write(&bad_backup_dir, b"blocker").unwrap();

        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![(
            r"C:\",
            vec![Ok(broken_root_like_desktop())],
        )]));
        let runner = MockCommandRunner::with_default_success();
        let err = fix(
            SYSTEM_ACL_ROOT_ID,
            &runner,
            &ModuleConfig::default(),
            &bad_backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await
        .unwrap_err();
        assert!(err.contains("Aborted"), "{err}");
        assert!(
            runner.executed().is_empty(),
            "icacls.exe must not run when backup fails: {:?}",
            runner.executed()
        );
    }

    #[tokio::test]
    async fn fix_aborts_before_icacls_when_sddl_is_missing() {
        let tmp = TempDir::new("system_acl_missing_sddl");
        let backup_dir = tmp.path().join("backups");
        let mut sec = broken_root_like_desktop();
        sec.sddl = None;

        let inspector: Arc<dyn AclInspector> =
            Arc::new(SequenceInspector::new(vec![(r"C:\", vec![Ok(sec)])]));
        let runner = MockCommandRunner::with_default_success();
        let err = fix(
            SYSTEM_ACL_ROOT_ID,
            &runner,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await
        .unwrap_err();
        assert!(!err.is_empty());
        assert!(runner.executed().is_empty());
        assert!(
            RegBackupManager::with_dir(backup_dir)
                .list_backups()
                .is_empty()
        );
    }

    #[test]
    fn repair_plan_ownership_handover_matrix() {
        let targets = system_dir_targets(Path::new(r"C:\Windows"));
        let target_for = |id: &str| {
            targets
                .iter()
                .find(|t| t.issue_id == id)
                .cloned()
                .expect("target id must exist")
        };

        let mut ti_explicit_bad = healthy_protected_system_dir();
        ti_explicit_bad.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            false,
        ));

        let mut ti_missing_admins = ti_explicit_bad.clone();
        ti_missing_admins
            .grants
            .as_mut()
            .unwrap()
            .retain(|entry| entry.grant.account.sid != ADMINISTRATORS_SID);

        let mut system_owned_protected = ti_explicit_bad.clone();
        system_owned_protected.owner = Some(acct(SYSTEM_SID, r"NT AUTHORITY\SYSTEM"));

        let mut system_program_data_bad = healthy_program_data();
        system_program_data_bad.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            false,
        ));

        let mut admin_owned_protected = ti_explicit_bad.clone();
        admin_owned_protected.owner = Some(acct(ADMINISTRATORS_SID, r"BUILTIN\Administrators"));

        let mut untrusted_owner_only = healthy_root();
        untrusted_owner_only.owner = Some(acct("S-1-5-21-1-2-3-1001", r"PC\User"));

        let mut untrusted_missing_admins = healthy_program_data();
        untrusted_missing_admins.owner = Some(acct("S-1-5-21-1-2-3-1001", r"PC\User"));
        untrusted_missing_admins
            .grants
            .as_mut()
            .unwrap()
            .retain(|entry| entry.grant.account.sid != ADMINISTRATORS_SID);

        struct OwnershipHandoverCase<'a> {
            case: &'a str,
            issue_id: &'a str,
            sec: DirSecurity,
            expect_take_owner: bool,
            expect_dacl_cmds: usize,
            expect_restore_sid: Option<&'a str>,
        }

        let cases = [
            OwnershipHandoverCase {
                case: "trusted_installer_protected_dir_explicit_bad_ace",
                issue_id: SYSTEM_ACL_WINDOWS_ID,
                sec: ti_explicit_bad,
                expect_take_owner: true,
                expect_dacl_cmds: 1,
                expect_restore_sid: Some(TRUSTED_INSTALLER_SID),
            },
            OwnershipHandoverCase {
                case: "trusted_installer_protected_dir_missing_admins",
                issue_id: SYSTEM_ACL_PROGRAM_FILES_ID,
                sec: ti_missing_admins,
                expect_take_owner: true,
                expect_dacl_cmds: 1,
                expect_restore_sid: Some(TRUSTED_INSTALLER_SID),
            },
            OwnershipHandoverCase {
                case: "system_owned_protected_dir_preserves_original_trusted_owner",
                issue_id: SYSTEM_ACL_WINDOWS_ID,
                sec: system_owned_protected,
                expect_take_owner: true,
                expect_dacl_cmds: 1,
                expect_restore_sid: Some(SYSTEM_SID),
            },
            OwnershipHandoverCase {
                case: "system_owned_program_data_bad_users_ace",
                issue_id: SYSTEM_ACL_PROGRAM_DATA_ID,
                sec: system_program_data_bad,
                expect_take_owner: true,
                expect_dacl_cmds: 1,
                expect_restore_sid: Some(SYSTEM_SID),
            },
            OwnershipHandoverCase {
                case: "admin_owned_protected_dir_skips_temp_ownership",
                issue_id: SYSTEM_ACL_WINDOWS_ID,
                sec: admin_owned_protected,
                expect_take_owner: false,
                expect_dacl_cmds: 1,
                expect_restore_sid: None,
            },
            OwnershipHandoverCase {
                case: "untrusted_owner_only_skips_temp_ownership",
                issue_id: SYSTEM_ACL_ROOT_ID,
                sec: untrusted_owner_only,
                expect_take_owner: false,
                expect_dacl_cmds: 0,
                expect_restore_sid: Some(TRUSTED_INSTALLER_SID),
            },
            OwnershipHandoverCase {
                case: "untrusted_owner_with_missing_admins_takes_temp_ownership",
                issue_id: SYSTEM_ACL_PROGRAM_DATA_ID,
                sec: untrusted_missing_admins,
                expect_take_owner: true,
                expect_dacl_cmds: 1,
                expect_restore_sid: Some(SYSTEM_SID),
            },
        ];

        for OwnershipHandoverCase {
            case,
            issue_id,
            sec,
            expect_take_owner,
            expect_dacl_cmds,
            expect_restore_sid,
        } in cases
        {
            let target = target_for(issue_id);
            let path = target.path.to_string_lossy().into_owned();
            let finding = evaluate_dir_security(&target, &sec)
                .unwrap_or_else(|e| panic!("{case}: unexpected evaluation error: {e}"))
                .unwrap_or_else(|| panic!("{case}: expected finding"));
            let plan = build_repair_plan(&target, &finding)
                .unwrap_or_else(|e| panic!("{case}: unexpected plan error: {e}"));

            if expect_take_owner {
                let take = plan
                    .take_owner
                    .as_ref()
                    .unwrap_or_else(|| panic!("{case}: expected take_owner command"));
                assert_eq!(
                    take.args,
                    vec![
                        path.clone(),
                        "/setowner".to_string(),
                        format!("*{ADMINISTRATORS_SID}"),
                    ],
                    "{case}: unexpected take_owner args"
                );
            } else {
                assert!(
                    plan.take_owner.is_none(),
                    "{case}: did not expect take_owner: {:?}",
                    plan.take_owner
                );
            }

            assert_eq!(
                plan.dacl_commands.len(),
                expect_dacl_cmds,
                "{case}: unexpected DACL command count: {:?}",
                plan.dacl_commands
            );

            match expect_restore_sid {
                Some(expected_sid) => {
                    let restore = plan
                        .restore_owner
                        .as_ref()
                        .unwrap_or_else(|| panic!("{case}: expected restore_owner command"));
                    assert_eq!(
                        restore.args,
                        vec![
                            path.clone(),
                            "/setowner".to_string(),
                            format!("*{expected_sid}"),
                        ],
                        "{case}: unexpected restore_owner args"
                    );
                    assert_eq!(
                        plan.expected_owner_sid.as_deref(),
                        Some(expected_sid),
                        "{case}: expected_owner_sid mismatch"
                    );
                }
                None => {
                    assert!(
                        plan.restore_owner.is_none(),
                        "{case}: did not expect restore_owner: {:?}",
                        plan.restore_owner
                    );
                    assert!(plan.expected_owner_sid.is_none(), "{case}");
                }
            }

            let flattened = plan.commands();
            for cmd in &flattened {
                assert!(
                    !cmd.args.iter().any(|a| a.eq_ignore_ascii_case("/T")),
                    "{case}: must never pass /T: {:?}",
                    cmd.args
                );
            }

            // Dry-run issue steps must match: backup + every planned icacls command + verification.
            let issue = build_issue(&target, &finding);
            assert_eq!(
                issue.fix_steps.len(),
                flattened.len() + 2,
                "{case}: dry-run fix_steps out of sync with planned commands"
            );
        }
    }

    #[tokio::test]
    async fn fix_restores_owner_when_midway_dacl_command_fails() {
        let take_owner_cmd = format!(
            "icacls.exe {} /setowner *{ADMINISTRATORS_SID}",
            r"C:\Program Files"
        );
        let inherit_cmd = format!("icacls.exe {} /inheritance:d", r"C:\Program Files");
        let restore_owner_cmd = format!(
            "icacls.exe {} /setowner *{TRUSTED_INSTALLER_SID}",
            r"C:\Program Files"
        );

        let mut broken_pf = healthy_protected_system_dir();
        broken_pf.sddl = Some(format!(
            "O:{TRUSTED_INSTALLER_SID}D:(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        broken_pf.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            true,
        ));

        #[derive(Clone, Copy)]
        enum FailureMode {
            TakeOwnerExit5,
            InheritanceExit5,
            DaclUpdateExit5,
            DaclUpdateSpawnErr,
            InheritanceAndRestoreExit5,
        }

        let cases = [
            (
                "take_owner_fails_skips_dacl_and_restore",
                FailureMode::TakeOwnerExit5,
                1usize,
                false,
            ),
            (
                "inheritance_disable_access_denied",
                FailureMode::InheritanceExit5,
                3usize,
                true,
            ),
            (
                "dacl_update_access_denied",
                FailureMode::DaclUpdateExit5,
                4usize,
                true,
            ),
            (
                "dacl_update_spawn_error",
                FailureMode::DaclUpdateSpawnErr,
                4usize,
                true,
            ),
            (
                "dacl_fails_and_restore_owner_also_fails",
                FailureMode::InheritanceAndRestoreExit5,
                3usize,
                true,
            ),
        ];

        for (case, mode, expected_call_count, expect_restore_last) in cases {
            let tmp = TempDir::new(case);
            let backup_dir = tmp.path().join("backups");
            let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![(
                r"C:\Program Files",
                vec![Ok(broken_pf.clone())],
            )]));

            let runner = MockCommandRunner::with_default_success();
            match mode {
                FailureMode::TakeOwnerExit5 => {
                    runner.add_response(
                        format!("/setowner *{ADMINISTRATORS_SID}"),
                        CmdOutput::failed(5, "Access is denied."),
                    );
                }
                FailureMode::InheritanceExit5 => {
                    runner
                        .add_response("/inheritance:d", CmdOutput::failed(5, "Access is denied."));
                }
                FailureMode::DaclUpdateExit5 => {
                    runner.add_response("/remove:g", CmdOutput::failed(5, "Access is denied."));
                }
                FailureMode::DaclUpdateSpawnErr => {
                    runner.add_error("/remove:g", "spawn failed");
                }
                FailureMode::InheritanceAndRestoreExit5 => {
                    runner
                        .add_response("/inheritance:d", CmdOutput::failed(5, "Access is denied."));
                    runner.add_response(
                        format!("/setowner *{TRUSTED_INSTALLER_SID}"),
                        CmdOutput::failed(5, "Access is denied."),
                    );
                }
            }

            let res = fix(
                SYSTEM_ACL_PROGRAM_FILES_ID,
                &runner,
                &ModuleConfig::default(),
                &backup_dir,
                Path::new(r"C:\Windows"),
                &inspector,
            )
            .await;
            assert!(res.is_err(), "{case}: expected fix() to fail");

            let executed = runner.executed();
            assert_eq!(
                executed.len(),
                expected_call_count,
                "{case}: unexpected executed sequence: {executed:?}"
            );
            assert_eq!(executed[0], take_owner_cmd, "{case}");
            if expected_call_count >= 2 {
                assert_eq!(executed[1], inherit_cmd, "{case}");
            }
            if expect_restore_last {
                assert_eq!(
                    executed.last().map(String::as_str),
                    Some(restore_owner_cmd.as_str()),
                    "{case}: ownership must be restored after mid-way DACL failure: {executed:?}"
                );
            } else {
                assert!(
                    !executed.contains(&restore_owner_cmd),
                    "{case}: must not restore ownership when take_owner never succeeded: {executed:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn fix_fails_if_post_verification_sees_unrestored_admin_owner() {
        let tmp = TempDir::new("system_acl_unrestored_owner");
        let backup_dir = tmp.path().join("backups");

        let mut broken_win = healthy_protected_system_dir();
        broken_win.sddl = Some(format!(
            "O:{TRUSTED_INSTALLER_SID}D:(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));
        broken_win.grants.as_mut().unwrap().push(dg(
            USERS_SID,
            r"BUILTIN\Users",
            FULL_CONTROL,
            false,
            false,
        ));

        let mut still_admin_owned = healthy_protected_system_dir();
        still_admin_owned.owner = Some(acct(ADMINISTRATORS_SID, r"BUILTIN\Administrators"));
        still_admin_owned.sddl = Some(format!(
            "O:{ADMINISTRATORS_SID}D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ));

        let inspector: Arc<dyn AclInspector> = Arc::new(SequenceInspector::new(vec![(
            r"C:\Windows",
            vec![Ok(broken_win), Ok(still_admin_owned)],
        )]));

        let runner = MockCommandRunner::with_default_success();
        let res = fix(
            SYSTEM_ACL_WINDOWS_ID,
            &runner,
            &ModuleConfig::default(),
            &backup_dir,
            Path::new(r"C:\Windows"),
            &inspector,
        )
        .await;
        assert!(
            res.is_err(),
            "fix() must fail if post-verification sees Administrators instead of TrustedInstaller"
        );

        let executed = runner.executed();
        assert_eq!(
            executed.len(),
            3,
            "expected temp owner + DACL update + restore owner before post-verification: {executed:?}"
        );
        assert_eq!(
            executed[0],
            format!(
                "icacls.exe {} /setowner *{ADMINISTRATORS_SID}",
                r"C:\Windows"
            )
        );
        assert_eq!(
            executed[2],
            format!(
                "icacls.exe {} /setowner *{TRUSTED_INSTALLER_SID}",
                r"C:\Windows"
            )
        );
    }
}
