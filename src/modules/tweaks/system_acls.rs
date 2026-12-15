//! Critical Windows system folder ownership and ACL integrity check & repair.
//!
//! Taking ownership of `C:\`, `C:\Program Files`, or `C:\Windows` — or granting
//! `Users` / `Authenticated Users` Full Control there — creates a local
//! privilege escalation risk, breaks Windows Update and Store apps, and causes
//! WinMedic's own elevated auto-relaunch and background task security checks to
//! refuse to run.
//!
//! Detection reads each folder's security descriptor directly via Win32 SIDs
//! and access masks ([`crate::utils::acl`]) without spawning subprocesses or
//! parsing localized `icacls` text. Repair is strictly non-recursive (never
//! passes `/T`), backs up the current SDDL before changing anything, targets
//! only the offending non-admin SIDs using language-independent `*S-1-...`
//! syntax, transfers ownership last, and re-inspects the folder to verify.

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
/// effective modify/full permissions on a directory (`FILE_WRITE_DATA`,
/// `FILE_APPEND_DATA`, `DELETE`, `GENERIC_ALL`, `GENERIC_WRITE`).
const ADMIN_ACCESS_CHECK_BITS: u32 = 0x1000_0000 | 0x4000_0000 | 0x0001_0000 | 0x0002;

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

fn sid_arg(sid: &str) -> String {
    format!("*{sid}")
}

fn push_cmd(out: &mut Vec<IcaclsCommand>, path: &str, args: &[&str], summary: impl Into<String>) {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(path.to_string());
    full.extend(args.iter().map(|s| (*s).to_string()));
    out.push(IcaclsCommand {
        args: full,
        summary: summary.into(),
    });
}

fn push_default_grants_for_null_dacl(
    out: &mut Vec<IcaclsCommand>,
    path: &str,
    kind: SystemDirKind,
) {
    match kind {
        SystemDirKind::Root => {
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{SYSTEM_SID}:(OI)(CI)(F)")],
                format!("Grant SYSTEM full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{ADMINISTRATORS_SID}:(OI)(CI)(F)")],
                format!("Grant Administrators full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(OI)(CI)(RX)")],
                format!("Grant Users read & execute on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(CI)(AD)")],
                format!("Grant Users create-folder access on {path}"),
            );
            push_cmd(
                out,
                path,
                &[
                    "/grant",
                    &format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(IO)(M)"),
                ],
                format!("Grant Authenticated Users inherit-only modify on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{AUTHENTICATED_USERS_SID}:(AD)")],
                format!("Grant Authenticated Users create-folder access on {path}"),
            );
        }
        SystemDirKind::ProgramData => {
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{SYSTEM_SID}:(OI)(CI)(F)")],
                format!("Grant SYSTEM full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{ADMINISTRATORS_SID}:(OI)(CI)(F)")],
                format!("Grant Administrators full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{CREATOR_OWNER_SID}:(OI)(CI)(IO)(F)")],
                format!("Grant CREATOR OWNER inherit-only full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(OI)(CI)(RX)")],
                format!("Grant Users read & execute on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(CI)(WD,AD,WEA,WA)")],
                format!("Grant Users standard ProgramData append access on {path}"),
            );
        }
        SystemDirKind::ProtectedSystemDir => {
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{TRUSTED_INSTALLER_SID}:(F)")],
                format!("Grant TrustedInstaller full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{TRUSTED_INSTALLER_SID}:(CI)(IO)(F)")],
                format!("Grant TrustedInstaller container-inherit full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{SYSTEM_SID}:(M)")],
                format!("Grant SYSTEM modify on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{SYSTEM_SID}:(OI)(CI)(IO)(F)")],
                format!("Grant SYSTEM inherit-only full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{ADMINISTRATORS_SID}:(M)")],
                format!("Grant Administrators modify on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{ADMINISTRATORS_SID}:(OI)(CI)(IO)(F)")],
                format!("Grant Administrators inherit-only full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{CREATOR_OWNER_SID}:(OI)(CI)(IO)(F)")],
                format!("Grant CREATOR OWNER inherit-only full control on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(RX)")],
                format!("Grant Users read & execute on {path}"),
            );
            push_cmd(
                out,
                path,
                &["/grant", &format!("*{USERS_SID}:(OI)(CI)(IO)(GR,GE)")],
                format!("Grant Users inherit-only read & execute on {path}"),
            );
            for app_sid in [ALL_APP_PACKAGES_SID, ALL_RESTRICTED_APP_PACKAGES_SID] {
                push_cmd(
                    out,
                    path,
                    &["/grant", &format!("*{app_sid}:(RX)")],
                    format!("Grant {app_sid} read & execute on {path}"),
                );
                push_cmd(
                    out,
                    path,
                    &["/grant", &format!("*{app_sid}:(OI)(CI)(IO)(GR,GE)")],
                    format!("Grant {app_sid} inherit-only read & execute on {path}"),
                );
            }
        }
    }
}

/// Build the ordered, strictly non-recursive `icacls.exe` repair plan for
/// `target` given `finding`.
///
/// Ownership is always transferred last so elevated DACL edits never lose
/// owner-based `WRITE_DAC` mid-way.
pub fn build_repair_commands(
    target: &SystemDirTarget,
    finding: &SystemAclFinding,
) -> Result<Vec<IcaclsCommand>, String> {
    let path = target.path.to_string_lossy().into_owned();
    let mut cmds = Vec::new();

    if target.allow_inheritance_disable()
        && (finding.needs_inheritance_disable() || finding.null_dacl)
    {
        push_cmd(
            &mut cmds,
            &path,
            &["/inheritance:d"],
            format!("Disable ACL inheritance on {path} (non-recursive)"),
        );
    }

    if finding.null_dacl {
        push_default_grants_for_null_dacl(&mut cmds, &path, target.kind);
    } else {
        if finding.missing_system {
            match target.kind {
                SystemDirKind::Root | SystemDirKind::ProgramData => push_cmd(
                    &mut cmds,
                    &path,
                    &["/grant", &format!("*{SYSTEM_SID}:(OI)(CI)(F)")],
                    format!("Ensure SYSTEM full control on {path}"),
                ),
                SystemDirKind::ProtectedSystemDir => {
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/grant", &format!("*{SYSTEM_SID}:(M)")],
                        format!("Ensure SYSTEM modify on {path}"),
                    );
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/grant", &format!("*{SYSTEM_SID}:(OI)(CI)(IO)(F)")],
                        format!("Ensure SYSTEM inherit-only full control on {path}"),
                    );
                }
            }
        }
        if finding.missing_admins {
            match target.kind {
                SystemDirKind::Root | SystemDirKind::ProgramData => push_cmd(
                    &mut cmds,
                    &path,
                    &["/grant", &format!("*{ADMINISTRATORS_SID}:(OI)(CI)(F)")],
                    format!("Ensure Administrators full control on {path}"),
                ),
                SystemDirKind::ProtectedSystemDir => {
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/grant", &format!("*{ADMINISTRATORS_SID}:(M)")],
                        format!("Ensure Administrators modify on {path}"),
                    );
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/grant", &format!("*{ADMINISTRATORS_SID}:(OI)(CI)(IO)(F)")],
                        format!("Ensure Administrators inherit-only full control on {path}"),
                    );
                }
            }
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
            match sid {
                USERS_SID => match target.kind {
                    SystemDirKind::Root => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant:r", &format!("*{USERS_SID}:(OI)(CI)(RX)")],
                            format!("Reset {display} on {path} to standard Read & Execute"),
                        );
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant", &format!("*{USERS_SID}:(CI)(AD)")],
                            format!("Keep standard create-folder access for {display} on {path}"),
                        );
                    }
                    SystemDirKind::ProgramData => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant:r", &format!("*{USERS_SID}:(OI)(CI)(RX)")],
                            format!("Reset {display} on {path} to standard Read & Execute"),
                        );
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant", &format!("*{USERS_SID}:(CI)(WD,AD,WEA,WA)")],
                            format!(
                                "Keep standard ProgramData append access for {display} on {path}"
                            ),
                        );
                    }
                    SystemDirKind::ProtectedSystemDir => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant:r", &format!("*{USERS_SID}:(RX)")],
                            format!("Reset {display} on {path} to Read & Execute"),
                        );
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant", &format!("*{USERS_SID}:(OI)(CI)(IO)(GR,GE)")],
                            format!("Set inherit-only Read & Execute for {display} on {path}"),
                        );
                    }
                },
                AUTHENTICATED_USERS_SID => match target.kind {
                    SystemDirKind::Root => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &[
                                "/grant:r",
                                &format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(IO)(M)"),
                            ],
                            format!("Reset {display} on {path} to standard inherit-only Modify"),
                        );
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant", &format!("*{AUTHENTICATED_USERS_SID}:(AD)")],
                            format!("Keep standard create-folder access for {display} on {path}"),
                        );
                    }
                    SystemDirKind::ProgramData | SystemDirKind::ProtectedSystemDir => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/remove:g", &sid_arg(sid)],
                            format!("Remove explicit write grant for {display} on {path}"),
                        );
                    }
                },
                ALL_APP_PACKAGES_SID | ALL_RESTRICTED_APP_PACKAGES_SID => match target.kind {
                    SystemDirKind::ProtectedSystemDir => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant:r", &format!("*{sid}:(RX)")],
                            format!("Reset {display} on {path} to Read & Execute"),
                        );
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant", &format!("*{sid}:(OI)(CI)(IO)(GR,GE)")],
                            format!("Set inherit-only Read & Execute for {display} on {path}"),
                        );
                    }
                    SystemDirKind::Root | SystemDirKind::ProgramData => {
                        push_cmd(
                            &mut cmds,
                            &path,
                            &["/grant:r", &format!("*{sid}:(RX)")],
                            format!("Downgrade {display} on {path} to Read & Execute"),
                        );
                    }
                },
                _ if sid.starts_with(CAPABILITY_SID_PREFIX) => {
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/grant:r", &format!("*{sid}:(RX)")],
                        format!(
                            "Downgrade Windows capability SID {display} on {path} to Read & Execute"
                        ),
                    );
                }
                _ => {
                    push_cmd(
                        &mut cmds,
                        &path,
                        &["/remove:g", &sid_arg(sid)],
                        format!("Remove non-admin allow ACE for {display} on {path}"),
                    );
                }
            }
        }
    }

    if finding.untrusted_owner.is_some() {
        push_cmd(
            &mut cmds,
            &path,
            &["/setowner", &sid_arg(target.default_owner_sid)],
            format!("Restore owner of {path} to {}", target.default_owner_name),
        );
    }

    Ok(cmds)
}

fn format_backup_snapshot(target: &SystemDirTarget, finding: &SystemAclFinding) -> String {
    let mut lines = vec![
        format!("# WinMedic ACL backup before non-recursive repair"),
        format!("# Timestamp: {}", chrono::Local::now().to_rfc3339()),
        format!("# Path: {}", target.path.display()),
    ];
    if let Some(owner) = &finding.untrusted_owner {
        lines.push(format!("# Previous owner: {} ({})", owner.name, owner.sid));
    }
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

/// Whether `issue_id` belongs to this submodule.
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

/// Back up the current ACL snapshot, apply strictly non-recursive `icacls.exe`
/// repairs, and re-inspect the directory to verify the fix succeeded.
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

    let commands = build_repair_commands(&target, &finding)?;
    if commands.is_empty() {
        return Ok(format!(
            "{} requires no permission changes.",
            target.path.display()
        ));
    }

    // Always back up the current SDDL snapshot before touching a system ACL.
    let backup_name = format!(
        "acl_{}_{}.sddl.txt",
        target.slug,
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    );
    let snapshot = format_backup_snapshot(&target, &finding);
    let backup_dir_owned = backup_dir.to_path_buf();
    let backup_path = tokio::task::spawn_blocking(move || {
        RegBackupManager::with_dir(backup_dir_owned).save_copy(&backup_name, snapshot.as_bytes())
    })
    .await
    .map_err(|e| format!("ACL backup task failed: {e}"))?
    .map_err(|e| {
        format!(
            "Aborted: could not back up the current permissions of {} ({e}). Nothing was changed.",
            target.path.display()
        )
    })?;

    for cmd in &commands {
        let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        let out = runner
            .run("icacls.exe", &arg_refs, Duration::from_secs(20))
            .await
            .map_err(|e| {
                format!(
                    "icacls.exe failed while trying to {} ({e}). Backup saved at {}.",
                    cmd.summary,
                    backup_path.display()
                )
            })?;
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
                "icacls.exe exited {code} while trying to {} ({detail}). Backup saved at {}.",
                cmd.summary,
                backup_path.display()
            ));
        }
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
    use crate::utils::cmd::MockCommandRunner;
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
            sddl: Some("O:S-1-5-21-USER D:(A;OICI;FA;;;AU)(A;OICI;FA;;;BU)".to_string()),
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
        // Ownership transfer MUST be the final command.
        let last = cmds.last().unwrap();
        assert_eq!(
            last.args,
            vec![r"C:\", "/setowner", &format!("*{TRUSTED_INSTALLER_SID}")]
        );
        // Capability SID is downgraded to (RX), not removed.
        assert!(
            cmds.iter()
                .any(|c| { c.args == vec![r"C:\", "/grant:r", &format!("*{WIN11_CAP_SID}:(RX)")] })
        );
        // Users and Authenticated Users are reset to Windows defaults.
        assert!(cmds.iter().any(|c| {
            c.args == vec![r"C:\", "/grant:r", &format!("*{USERS_SID}:(OI)(CI)(RX)")]
        }));
        assert!(cmds.iter().any(|c| {
            c.args
                == vec![
                    r"C:\",
                    "/grant:r",
                    &format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(IO)(M)"),
                ]
        }));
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
        assert_eq!(cmds[0].args, vec![r"C:\Program Files", "/inheritance:d"]);
        assert!(cmds.iter().any(|c| {
            c.args
                == vec![
                    r"C:\Program Files",
                    "/grant:r",
                    &format!("*{USERS_SID}:(RX)"),
                ]
        }));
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
        assert!(cmds.iter().any(|c| {
            c.args
                == vec![
                    r"C:\ProgramData",
                    "/grant",
                    &format!("*{USERS_SID}:(CI)(WD,AD,WEA,WA)"),
                ]
        }));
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

        // Verify a backup SDDL file was written into backup_dir.
        let backups: Vec<_> = std::fs::read_dir(&backup_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".sddl.txt"))
            .collect();
        assert_eq!(backups.len(), 1);
        let content = std::fs::read_to_string(backups[0].path()).unwrap();
        assert!(content.contains("SDDL=O:S-1-5-21-USER"));

        // Verify every command ran icacls.exe without /T.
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
        assert_eq!(cmds[0].args, vec![r"C:\Windows", "/inheritance:d"]);
        assert!(cmds.iter().any(|c| {
            c.args
                == vec![
                    r"C:\Windows",
                    "/grant",
                    &format!("*{TRUSTED_INSTALLER_SID}:(F)"),
                ]
        }));
        assert!(
            cmds.iter().any(|c| {
                c.args == vec![r"C:\Windows", "/grant", &format!("*{USERS_SID}:(RX)")]
            })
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
}
