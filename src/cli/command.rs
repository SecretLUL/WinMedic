//! Single-point CLI flag parsing, typed [`CliCommand`] resolution, and issue-ID validation.

use crate::cli::output::OutputOptions;
use crate::engine::runner::ModuleFilter;
use clap::{ArgGroup, Parser};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

pub use crate::engine::issue::MAX_ISSUE_ID_LEN;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum IssueIdError {
    Empty,
    EmptySegment { raw: String },
    Invalid { id: String, reason: String },
}

impl std::fmt::Display for IssueIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "--fix requires at least one issue ID."),
            Self::EmptySegment { raw } => {
                write!(f, "--fix contains an empty issue ID segment in '{raw}'.")
            }
            Self::Invalid { id, reason } => write!(f, "Invalid issue ID '{id}': {reason}."),
        }
    }
}

impl std::error::Error for IssueIdError {}

pub fn validate_issue_id(id: &str) -> Result<&str, IssueIdError> {
    let reason = if id.is_empty() || id.trim() != id {
        Some("must not be empty or have leading/trailing whitespace".into())
    } else if id.len() > MAX_ISSUE_ID_LEN {
        Some(format!(
            "exceeds maximum length of {MAX_ISSUE_ID_LEN} characters"
        ))
    } else if id.starts_with('-') {
        Some("must not start with '-'".into())
    } else if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        Some("must not contain leading/trailing dots or '..'".into())
    } else if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        Some("only ASCII letters, digits, '_', '-', and '.' are allowed".into())
    } else {
        None
    };
    reason.map_or(Ok(id), |reason| {
        Err(IssueIdError::Invalid {
            id: id.into(),
            reason,
        })
    })
}

pub fn parse_issue_id_list<S: AsRef<str>>(raw_values: &[S]) -> Result<Vec<String>, IssueIdError> {
    if raw_values.is_empty() {
        return Err(IssueIdError::Empty);
    }
    let (mut seen, mut ids, mut empty_raw) = (HashSet::new(), Vec::new(), None);
    for raw in raw_values.iter().map(AsRef::as_ref) {
        for seg in raw.split(',').map(str::trim) {
            if seg.is_empty() {
                empty_raw.get_or_insert_with(|| raw.to_string());
                continue;
            }
            validate_issue_id(seg)?;
            if seen.insert(seg.to_ascii_lowercase()) {
                ids.push(seg.to_string());
            }
        }
    }
    if ids.is_empty() {
        return Err(IssueIdError::Empty);
    }
    empty_raw.map_or(Ok(ids), |raw| Err(IssueIdError::EmptySegment { raw }))
}

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(
    name = "WinMedic",
    version,
    about = "WinMedic - Advanced Windows Self-Healing & Diagnostic GUI in Rust",
    long_about = "A high-performance Windows utility that automatically diagnoses, categorizes, and safely repairs Windows errors, update stalls, registry bloat, and network issues.

Started with no arguments it opens its desktop window. Every flag below runs headless instead, reporting to the console it was started from.

Read-only inspection commands (--status, --show, --list-modules, --history) do not mutate Windows and can run without Administrator rights (subject to %ProgramData%\\WinMedic file permissions). All scan, repair, backup, rollback, archive, and uninstall commands require Administrator rights.

Exit codes (headless mode):
  0  no open issues above info level (or command succeeded)
  1  open warnings
  2  open critical issues
  3  at least one repair, verification, or rollback failed
  4  started without Administrator privileges
  5  internal error, unreadable state/config, or the --output report could not be written
  6  aborted with Ctrl+C
  7  at least one check could not run, so the findings are incomplete
  8  the command line was not understood or a targeted action was refused; nothing was changed

2 and 3 can also come with an incomplete scan; without --json, the console output names each failed module (\"[X] Module ... failed\").",
    group(ArgGroup::new("scan_flow").args(["scan", "auto_fix", "offline", "only", "skip", "output", "output_ai"]).multiple(true).conflicts_with_all(["single_agent_cmd", "fix"])),
    group(ArgGroup::new("single_agent_cmd").args(["status", "show", "list_modules", "history", "backups", "rollback", "archive", "unarchive"]).multiple(false)),
    group(ArgGroup::new("repair_target").args(["auto_fix", "fix"]).multiple(false)),
)]
pub struct CliArgs {
    /// Run diagnostic scan in headless CLI mode and output report
    #[arg(short, long)]
    pub scan: bool,
    /// Automatically repair all safe detected issues in headless mode
    #[arg(short, long)]
    pub auto_fix: bool,
    /// Show what would be repaired or rolled back without changing anything (implies a scan when used without --fix or --rollback)
    #[arg(short, long, conflicts_with_all = ["status", "show", "list_modules", "history", "backups", "archive", "unarchive", "no_vss", "allow_high_risk", "verify"])]
    pub dry_run: bool,
    /// Output results as structured JSON
    #[arg(short, long)]
    pub json: bool,
    /// Scrub usernames, computer names, domains, user profile paths, SIDs, and URL query secrets from CLI output
    #[arg(long)]
    pub redact: bool,
    /// Save report to file (.html, .md, or .json based on extension)
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Save a privacy-redacted, AI-ready diagnostic summary to a file
    #[arg(long, value_name = "FILE")]
    pub output_ai: Option<PathBuf>,
    /// Skip creating a Windows System Restore point before --auto-fix or --fix repairs. Without it, repairs stop before the first one when Windows creates no restore point
    #[arg(long, requires = "repair_target", conflicts_with_all = ["dry_run", "single_agent_cmd", "uninstall"])]
    pub no_vss: bool,
    /// Run only the specified comma-separated diagnostic modules (e.g. network,storage)
    #[arg(long, value_name = "MODULE_IDS", conflicts_with_all = ["skip", "offline"])]
    pub only: Option<String>,
    /// Skip the specified comma-separated diagnostic modules (e.g. tweaks,event_log)
    #[arg(long, value_name = "MODULE_IDS", conflicts_with = "offline")]
    pub skip: Option<String>,
    /// Show compact summary of the last saved scan without rescanning
    #[arg(long)]
    pub status: bool,
    /// Show full untruncated details for one issue ID from the last saved scan
    #[arg(long, value_name = "ISSUE_ID")]
    pub show: Option<String>,
    /// List all registered diagnostic module IDs, names, and descriptions
    #[arg(long)]
    pub list_modules: bool,
    /// Show recent entries from WinMedic's audit history (history.jsonl)
    #[arg(long)]
    pub history: bool,
    /// With --history: limit output to the most recent N entries (default: 20)
    #[arg(long, value_name = "N", requires = "history", conflicts_with_all = ["scan_flow", "fix", "dry_run", "status", "show", "list_modules", "backups", "rollback", "archive", "unarchive", "uninstall"])]
    pub last: Option<usize>,
    /// Repair only the specified issue ID(s) (comma-separated and/or repeated --fix flags)
    #[arg(long, value_name = "ISSUE_IDS", conflicts_with = "single_agent_cmd")]
    pub fix: Vec<String>,
    /// With --fix: allow repairing RiskScore::High findings (use only after explicit user confirmation)
    #[arg(long, requires = "fix", conflicts_with_all = ["scan_flow", "single_agent_cmd", "dry_run", "uninstall"])]
    pub allow_high_risk: bool,
    /// With --fix: re-scan only affected module(s) after live repairs to verify resolution
    #[arg(long, requires = "fix", conflicts_with_all = ["scan_flow", "single_agent_cmd", "dry_run", "uninstall"])]
    pub verify: bool,
    /// List anchored registry backups (with SHA-256 verification) and Windows restore points
    #[arg(long)]
    pub backups: bool,
    /// Restore an anchored registry backup by ID (combine with --dry-run to verify without importing)
    #[arg(long, value_name = "BACKUP_ID")]
    pub rollback: Option<String>,
    /// Hide an issue ID from future scans, health scores, and repairs
    #[arg(long, value_name = "ISSUE_ID")]
    pub archive: Option<String>,
    /// Stop hiding a previously archived issue ID
    #[arg(long, value_name = "ISSUE_ID")]
    pub unarchive: Option<String>,
    /// How the scheduled task of a version up to 1.1 starts WinMedic. There is no background scan any more: the run removes that task and ends.
    #[arg(long, hide = true, exclusive = true)]
    pub helper: bool,
    /// Remove what a version up to 1.1 may have registered with Windows (its background scan task). Run this before deleting winmedic.exe. Settings, logs and registry backups stay unless --purge is given.
    #[arg(long, conflicts_with_all = ["scan_flow", "single_agent_cmd", "fix", "dry_run", "json", "redact", "no_vss", "allow_high_risk", "verify", "last"])]
    pub uninstall: bool,
    /// With --uninstall: also delete %ProgramData%\WinMedic (settings, logs, reports, and registry backups) and HKLM\SOFTWARE\WinMedic (the registry backups a rollback needs)
    #[arg(long, requires = "uninstall", conflicts_with_all = ["scan_flow", "single_agent_cmd", "fix", "dry_run", "json", "redact", "no_vss", "allow_high_risk", "verify", "last"])]
    pub purge: bool,
    /// Diagnose (and with --auto-fix or --dry-run, repair) an offline Windows installation (e.g. D:\Windows from WinRE or a recovery USB stick)
    #[arg(long, value_name = "WINDOWS_DIR")]
    pub offline: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectCommand {
    Status,
    Show { issue_id: String },
    ListModules,
    History { last: Option<usize> },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetedFixCommand {
    pub raw_fix_ids: Vec<String>,
    pub dry_run: bool,
    pub no_vss: bool,
    pub allow_high_risk: bool,
    pub verify: bool,
    pub output: OutputOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyCommand {
    Backups,
    Rollback { backup_id: String, dry_run: bool },
    Archive { issue_id: String },
    Unarchive { issue_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    Online { filter: Option<ModuleFilter> },
    Offline { windows_dir: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanAction {
    ScanOnly,
    AutoFix { no_vss: bool },
    DryRun,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCommand {
    pub target: ScanTarget,
    pub action: ScanAction,
    pub output_report: Option<PathBuf>,
    pub output_ai: Option<PathBuf>,
    pub output: OutputOptions,
}

impl ScanCommand {
    pub fn runs_repairs(&self) -> bool {
        matches!(self.action, ScanAction::AutoFix { .. } | ScanAction::DryRun)
    }
    pub fn is_dry_run(&self) -> bool {
        matches!(self.action, ScanAction::DryRun)
    }
    pub fn no_vss(&self) -> bool {
        matches!(self.action, ScanAction::AutoFix { no_vss: true })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Gui,
    Helper,
    Uninstall {
        purge: bool,
    },
    Inspect {
        command: InspectCommand,
        output: OutputOptions,
    },
    Fix(TargetedFixCommand),
    Safety {
        command: SafetyCommand,
        output: OutputOptions,
    },
    Scan(ScanCommand),
}

impl CliCommand {
    pub fn resolve(args: CliArgs) -> Result<Self, String> {
        let has_scan_flow = args.scan
            || args.auto_fix
            || args.offline.is_some()
            || args.only.is_some()
            || args.skip.is_some()
            || args.output.is_some()
            || args.output_ai.is_some();
        let has_single_agent = args.status
            || args.show.is_some()
            || args.list_modules
            || args.history
            || args.backups
            || args.rollback.is_some()
            || args.archive.is_some()
            || args.unarchive.is_some();
        // Fail closed even if clap attributes drift (clap waives `requires` on conflicting flags).
        if args.purge && !args.uninstall {
            return Err("--purge requires --uninstall.".into());
        }
        if (args.uninstall || args.purge)
            && (has_scan_flow
                || has_single_agent
                || !args.fix.is_empty()
                || args.dry_run
                || args.json
                || args.redact
                || args.no_vss
                || args.allow_high_risk
                || args.verify
                || args.last.is_some())
        {
            return Err("--uninstall/--purge cannot be combined with other options.".into());
        }
        if args.last.is_some()
            && (!args.history || has_scan_flow || !args.fix.is_empty() || args.dry_run)
        {
            return Err("--last can only be used with --history.".into());
        }
        if (args.allow_high_risk || args.verify)
            && (args.fix.is_empty() || args.dry_run || has_scan_flow || has_single_agent)
        {
            return Err("--allow-high-risk and --verify require live --fix.".into());
        }
        if args.no_vss
            && ((!args.auto_fix && args.fix.is_empty()) || args.dry_run || has_single_agent)
        {
            return Err("--no-vss requires live --auto-fix or --fix.".into());
        }

        let output = OutputOptions {
            json: args.json,
            redact: args.redact,
        };
        if args.helper {
            return Ok(Self::Helper);
        }
        if args.uninstall {
            return Ok(Self::Uninstall { purge: args.purge });
        }
        if let Some(command) = args
            .status
            .then_some(InspectCommand::Status)
            .or_else(|| args.show.map(|issue_id| InspectCommand::Show { issue_id }))
            .or_else(|| args.list_modules.then_some(InspectCommand::ListModules))
            .or_else(|| {
                args.history
                    .then_some(InspectCommand::History { last: args.last })
            })
        {
            return Ok(Self::Inspect { command, output });
        }
        if !args.fix.is_empty() {
            let live = !args.dry_run;
            return Ok(Self::Fix(TargetedFixCommand {
                raw_fix_ids: args.fix,
                dry_run: args.dry_run,
                no_vss: live && args.no_vss,
                allow_high_risk: live && args.allow_high_risk,
                verify: live && args.verify,
                output,
            }));
        }
        if let Some(command) = args
            .backups
            .then_some(SafetyCommand::Backups)
            .or_else(|| {
                args.rollback.map(|id| SafetyCommand::Rollback {
                    backup_id: id,
                    dry_run: args.dry_run,
                })
            })
            .or_else(|| {
                args.archive
                    .map(|issue_id| SafetyCommand::Archive { issue_id })
            })
            .or_else(|| {
                args.unarchive
                    .map(|issue_id| SafetyCommand::Unarchive { issue_id })
            })
        {
            return Ok(Self::Safety { command, output });
        }
        let headless = args.scan
            || args.auto_fix
            || args.offline.is_some()
            || args.only.is_some()
            || args.skip.is_some()
            || args.output.is_some()
            || args.output_ai.is_some()
            || args.dry_run
            || args.json
            || args.redact;
        if !headless {
            return Ok(Self::Gui);
        }
        let target = match (args.offline, args.only, args.skip) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                return Err("--only and --skip cannot be used with --offline.".into());
            }
            (None, Some(_), Some(_)) => {
                return Err("--only and --skip cannot be used together.".into());
            }
            (Some(windows_dir), None, None) => ScanTarget::Offline { windows_dir },
            (None, Some(raw), None) => ScanTarget::Online {
                filter: Some(ModuleFilter::Only(ModuleFilter::parse_id_list(&raw))),
            },
            (None, None, Some(raw)) => ScanTarget::Online {
                filter: Some(ModuleFilter::Skip(ModuleFilter::parse_id_list(&raw))),
            },
            (None, None, None) => ScanTarget::Online { filter: None },
        };
        let action = if args.dry_run {
            ScanAction::DryRun
        } else if args.auto_fix {
            ScanAction::AutoFix {
                no_vss: args.no_vss,
            }
        } else {
            ScanAction::ScanOnly
        };
        Ok(Self::Scan(ScanCommand {
            target,
            action,
            output_report: args.output,
            output_ai: args.output_ai,
            output,
        }))
    }

    pub fn uses_console(&self) -> bool {
        !matches!(self, Self::Gui)
    }

    pub fn crash_mode(&self) -> &'static str {
        match self {
            Self::Gui => "window",
            Self::Helper => "helper",
            Self::Uninstall { .. } => "--uninstall",
            Self::Inspect {
                command: InspectCommand::Status,
                ..
            } => "--status",
            Self::Inspect {
                command: InspectCommand::Show { .. },
                ..
            } => "--show",
            Self::Inspect {
                command: InspectCommand::ListModules,
                ..
            } => "--list-modules",
            Self::Inspect {
                command: InspectCommand::History { .. },
                ..
            } => "--history",
            Self::Fix(f) if f.dry_run => "--dry-run --fix",
            Self::Fix(_) => "--fix",
            Self::Safety {
                command: SafetyCommand::Backups,
                ..
            } => "--backups",
            Self::Safety {
                command: SafetyCommand::Rollback { dry_run: true, .. },
                ..
            } => "--dry-run --rollback",
            Self::Safety {
                command: SafetyCommand::Rollback { .. },
                ..
            } => "--rollback",
            Self::Safety {
                command: SafetyCommand::Archive { .. },
                ..
            } => "--archive",
            Self::Safety {
                command: SafetyCommand::Unarchive { .. },
                ..
            } => "--unarchive",
            Self::Scan(s) if matches!(s.target, ScanTarget::Offline { .. }) => "--offline",
            Self::Scan(s) if matches!(s.action, ScanAction::AutoFix { .. }) => "--auto-fix",
            Self::Scan(s) if s.is_dry_run() => "--dry-run",
            Self::Scan(_) => "--scan",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::exit_code;

    fn parse(args: &[&str]) -> Result<CliArgs, clap::Error> {
        CliArgs::try_parse_from(std::iter::once("winmedic").chain(args.iter().copied()))
    }

    #[test]
    fn issue_id_validation_table() {
        let (max, long) = (
            "a".repeat(MAX_ISSUE_ID_LEN),
            "a".repeat(MAX_ISSUE_ID_LEN + 1),
        );
        for ok in ["net_dns_failure", "storage-disk.0_WARN", max.as_str()] {
            assert!(validate_issue_id(ok).is_ok(), "{ok:?}");
        }
        let bad = "|   | net|net |a b|-f|.|..|.a|a.|a..b|../x|a\\b|a/b|a:b|a;b|a\0b|net_ü";
        for id in bad.split('|').chain([long.as_str()]) {
            assert!(validate_issue_id(id).is_err(), "{id:?}");
        }
        assert_eq!(
            parse_issue_id_list(&["net_dns, clock", "NET_DNS", "id-1.ok"]).unwrap(),
            vec!["net_dns", "clock", "id-1.ok"]
        );
        assert!(parse_issue_id_list::<&str>(&[]).is_err());
        for s in ["", " , ", "a,,b", "a,", ",a", "../bad", long.as_str()] {
            assert!(parse_issue_id_list(&[s]).is_err(), "{s:?}");
        }
    }

    #[test]
    fn clap_debug_assert_and_conflict_table() {
        use clap::CommandFactory;
        CliArgs::command().debug_assert();
        assert_eq!(
            exit_code::from_command_line(parse(&["--help"]).unwrap_err().use_stderr()),
            exit_code::OK
        );
        let bad = "--helper --scan;--helper --uninstall;--purge;--uninstall --json;\
--uninstall --redact;--uninstall --scan;--uninstall --status;--status --backups;\
--status --scan;--fix a --auto-fix;--fix a --status;--last 5;--no-vss --scan;\
--auto-fix --dry-run --no-vss;--fix a --dry-run --verify;--fix a --dry-run --allow-high-risk;\
--auto-fix --allow-high-risk;--status --dry-run;--backups --dry-run;--archive a --dry-run;\
--only net --skip stor;--only net --offline D:\\Windows;--skip stor --offline D:\\Windows;\
--rollback r.reg --verify;--rollback r.reg --allow-high-risk;--rollback r.reg --no-vss;\
--auto-fix --purge;--dry-run --purge;--json --purge;--status --last 3";
        for c in bad.split(';') {
            let argv: Vec<&str> = c.split_whitespace().collect();
            assert_eq!(
                exit_code::from_command_line(parse(&argv).unwrap_err().use_stderr()),
                exit_code::USAGE,
                "{c}"
            );
        }

        let base = CliArgs {
            scan: false,
            auto_fix: false,
            dry_run: false,
            json: false,
            redact: false,
            output: None,
            output_ai: None,
            no_vss: false,
            only: None,
            skip: None,
            status: false,
            show: None,
            list_modules: false,
            history: false,
            last: None,
            fix: vec![],
            allow_high_risk: false,
            verify: false,
            backups: false,
            rollback: None,
            archive: None,
            unarchive: None,
            helper: false,
            uninstall: false,
            purge: false,
            offline: None,
        };
        let invalid_resolved = [
            (
                "purge_only",
                CliArgs {
                    purge: true,
                    ..base.clone()
                },
            ),
            (
                "auto_fix_purge",
                CliArgs {
                    auto_fix: true,
                    purge: true,
                    ..base.clone()
                },
            ),
            (
                "rollback_verify",
                CliArgs {
                    rollback: Some("r".into()),
                    verify: true,
                    ..base.clone()
                },
            ),
            (
                "rollback_high_risk",
                CliArgs {
                    rollback: Some("r".into()),
                    allow_high_risk: true,
                    ..base.clone()
                },
            ),
            (
                "rollback_no_vss",
                CliArgs {
                    rollback: Some("r".into()),
                    no_vss: true,
                    ..base.clone()
                },
            ),
            (
                "status_last",
                CliArgs {
                    status: true,
                    last: Some(3),
                    ..base.clone()
                },
            ),
        ];
        for (name, args) in invalid_resolved {
            assert!(
                CliCommand::resolve(args).is_err(),
                "resolve must reject {name}"
            );
        }
    }

    #[test]
    fn cli_command_resolve_table() {
        let resolve = |s: &str| {
            CliCommand::resolve(parse(&s.split_whitespace().collect::<Vec<_>>()).unwrap()).unwrap()
        };
        let cases = "|0|window;--helper|1|helper;--uninstall|1|--uninstall;--uninstall --purge|1|--uninstall;\
--status --json --redact|1|--status;--show net_dns|1|--show;--list-modules --json|1|--list-modules;\
--history --last 5 --redact|1|--history;--fix a --fix b,c --no-vss --allow-high-risk --verify --json --redact|1|--fix;\
--dry-run --fix a,b|1|--dry-run --fix;--backups --json|1|--backups;\
--dry-run --rollback r.reg --redact|1|--dry-run --rollback;--archive net_dns|1|--archive;\
--unarchive net_dns|1|--unarchive;--scan --only network,storage --output o.html|1|--scan;\
--auto-fix --no-vss --skip tweaks|1|--auto-fix;--offline D:\\Windows --dry-run --output-ai a.md|1|--offline";
        for row in cases.split(';') {
            let mut it = row.split('|');
            let (raw, con, mode) = (
                it.next().unwrap(),
                it.next().unwrap() == "1",
                it.next().unwrap(),
            );
            let cmd = resolve(raw);
            assert_eq!((cmd.uses_console(), cmd.crash_mode()), (con, mode), "{raw}");
        }
        let CliCommand::Fix(f) =
            resolve("--fix a --fix b,c --no-vss --allow-high-risk --verify --json --redact")
        else {
            panic!()
        };
        assert!(
            f.raw_fix_ids == vec!["a", "b,c"]
                && f.no_vss
                && f.allow_high_risk
                && f.verify
                && f.output.json
                && f.output.redact
        );
        let CliCommand::Scan(s) = resolve("--scan --only network,storage --output o.html") else {
            panic!()
        };
        assert_eq!(
            s.target,
            ScanTarget::Online {
                filter: Some(ModuleFilter::Only(vec!["network".into(), "storage".into()]))
            }
        );
    }
}
