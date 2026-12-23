//! Single-point CLI flag parsing, typed [`CliCommand`] resolution, and
//! canonical issue-ID validation.
//!
//! Raw flags arrive in [`CliArgs`] (preserving full clap compatibility and
//! `--help` output) and are resolved *once* via [`CliCommand::resolve`] into a
//! typed [`CliCommand`] enum where illegal flag combinations are
//! unrepresentable. Every downstream consumer (`main.rs`, `cli`, `cli_inspect`,
//! `cli_fix`, `cli_safety`) dispatches exhaustively on [`CliCommand`] and
//! shares one canonical issue-ID validator ([`validate_issue_id`] /
//! [`parse_issue_id_list`]).

use crate::cli::output::OutputOptions;
use crate::engine::runner::ModuleFilter;
use clap::{ArgGroup, Parser};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

/// Maximum accepted length for a single CLI issue ID across all commands
/// (`--show`, `--fix`, `--archive`, `--unarchive`).
pub const MAX_ISSUE_ID_LEN: usize = 128;

/// Validation failure returned by [`validate_issue_id`] and
/// [`parse_issue_id_list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum IssueIdError {
    /// No issue IDs were provided after trimming whitespace.
    Empty,
    /// A comma-separated argument contained an empty segment (e.g. `a,,b` or `a,`).
    EmptySegment { raw: String },
    /// An ID exceeded [`MAX_ISSUE_ID_LEN`] or contained disallowed characters/patterns.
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

/// Canonical validator for a single CLI issue ID used by `--show`, `--fix`,
/// `--archive`, and `--unarchive`.
///
/// Rejects empty strings, leading/trailing whitespace, IDs longer than
/// [`MAX_ISSUE_ID_LEN`] (`128`), leading `-`, leading/trailing `.` or `..`,
/// and any byte outside ASCII alphanumerics, `_`, `-`, and `.`.
pub fn validate_issue_id(id: &str) -> Result<&str, IssueIdError> {
    if id.is_empty() || id.trim() != id {
        return Err(IssueIdError::Invalid {
            id: id.to_string(),
            reason: "must not be empty or have leading/trailing whitespace".to_string(),
        });
    }
    if id.len() > MAX_ISSUE_ID_LEN {
        return Err(IssueIdError::Invalid {
            id: id.to_string(),
            reason: format!("exceeds maximum length of {MAX_ISSUE_ID_LEN} characters"),
        });
    }
    if id.starts_with('-') {
        return Err(IssueIdError::Invalid {
            id: id.to_string(),
            reason: "must not start with '-'".to_string(),
        });
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(IssueIdError::Invalid {
            id: id.to_string(),
            reason: "must not contain leading/trailing dots or '..'".to_string(),
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(IssueIdError::Invalid {
            id: id.to_string(),
            reason: "only ASCII letters, digits, '_', '-', and '.' are allowed".to_string(),
        });
    }
    Ok(id)
}

/// Parse one or more comma-separated issue ID flag values (e.g. `--fix`).
///
/// Trims whitespace around comma segments, validates every segment through
/// [`validate_issue_id`], deduplicates ASCII case-insensitively while
/// preserving first-seen spelling and order, and rejects empty lists or empty
/// comma segments alongside valid IDs.
pub fn parse_issue_id_list<S: AsRef<str>>(raw_values: &[S]) -> Result<Vec<String>, IssueIdError> {
    if raw_values.is_empty() {
        return Err(IssueIdError::Empty);
    }

    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    let mut empty_segment_raw: Option<String> = None;

    for raw_item in raw_values {
        let raw = raw_item.as_ref();
        for segment in raw.split(',') {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                if empty_segment_raw.is_none() {
                    empty_segment_raw = Some(raw.to_string());
                }
                continue;
            }
            validate_issue_id(trimmed)?;
            if seen.insert(trimmed.to_ascii_lowercase()) {
                ids.push(trimmed.to_string());
            }
        }
    }

    if ids.is_empty() {
        return Err(IssueIdError::Empty);
    }
    if let Some(raw) = empty_segment_raw {
        return Err(IssueIdError::EmptySegment { raw });
    }
    Ok(ids)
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
    group(
        ArgGroup::new("scan_flow")
            .args(["scan", "auto_fix", "offline", "only", "skip", "output", "output_ai"])
            .multiple(true)
            .conflicts_with("agent_cmd")
    ),
    group(
        ArgGroup::new("agent_cmd")
            .args([
                "status",
                "show",
                "list_modules",
                "history",
                "fix",
                "backups",
                "rollback",
                "archive",
                "unarchive",
            ])
            .multiple(true)
    ),
    group(
        ArgGroup::new("repair_target")
            .args(["auto_fix", "fix"])
            .multiple(false)
    ),
)]
pub struct CliArgs {
    /// Run diagnostic scan in headless CLI mode and output report
    #[arg(short, long)]
    pub scan: bool,

    /// Automatically repair all safe detected issues in headless mode
    #[arg(short, long)]
    pub auto_fix: bool,

    /// Show what would be repaired or rolled back without changing anything (implies a scan when used without --fix or --rollback)
    #[arg(
        short,
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "archive",
            "unarchive",
            "uninstall",
            "purge",
            "no_vss",
            "allow_high_risk",
            "verify",
        ]
    )]
    pub dry_run: bool,

    /// Output results as structured JSON
    #[arg(short, long, conflicts_with_all = ["uninstall", "purge"])]
    pub json: bool,

    /// Scrub usernames, computer names, domains, user profile paths, SIDs, and URL query secrets from CLI output
    #[arg(long, conflicts_with_all = ["uninstall", "purge"])]
    pub redact: bool,

    /// Save report to file (.html, .md, or .json based on extension)
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["uninstall", "purge"])]
    pub output: Option<PathBuf>,

    /// Save a privacy-redacted, AI-ready diagnostic summary to a file
    #[arg(long, value_name = "FILE", conflicts_with_all = ["uninstall", "purge"])]
    pub output_ai: Option<PathBuf>,

    /// Skip creating a Windows System Restore point before --auto-fix or --fix repairs. Without it, repairs stop before the first one when Windows creates no restore point
    #[arg(
        long,
        requires = "repair_target",
        conflicts_with_all = ["dry_run", "uninstall", "purge"]
    )]
    pub no_vss: bool,

    /// Run only the specified comma-separated diagnostic modules (e.g. network,storage)
    #[arg(
        long,
        value_name = "MODULE_IDS",
        conflicts_with_all = ["skip", "offline", "uninstall", "purge"]
    )]
    pub only: Option<String>,

    /// Skip the specified comma-separated diagnostic modules (e.g. tweaks,event_log)
    #[arg(
        long,
        value_name = "MODULE_IDS",
        conflicts_with_all = ["only", "offline", "uninstall", "purge"]
    )]
    pub skip: Option<String>,

    /// Show compact summary of the last saved scan without rescanning
    #[arg(
        long,
        conflicts_with_all = [
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub status: bool,

    /// Show full untruncated details for one issue ID from the last saved scan
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub show: Option<String>,

    /// List all registered diagnostic module IDs, names, and descriptions
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub list_modules: bool,

    /// Show recent entries from WinMedic's audit history (history.jsonl)
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "fix",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub history: bool,

    /// With --history: limit output to the most recent N entries (default: 20)
    #[arg(
        long,
        value_name = "N",
        requires = "history",
        conflicts_with_all = [
            "scan_flow",
            "status",
            "show",
            "list_modules",
            "fix",
            "allow_high_risk",
            "verify",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "uninstall",
            "purge",
        ]
    )]
    pub last: Option<usize>,

    /// Repair only the specified issue ID(s) (comma-separated and/or repeated --fix flags)
    #[arg(
        long,
        value_name = "ISSUE_IDS",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub fix: Vec<String>,

    /// With --fix: allow repairing RiskScore::High findings (use only after explicit user confirmation)
    #[arg(
        long,
        requires = "fix",
        conflicts_with_all = [
            "scan_flow",
            "dry_run",
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "uninstall",
            "purge",
        ]
    )]
    pub allow_high_risk: bool,

    /// With --fix: re-scan only affected module(s) after live repairs to verify resolution
    #[arg(
        long,
        requires = "fix",
        conflicts_with_all = [
            "scan_flow",
            "dry_run",
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "backups",
            "rollback",
            "archive",
            "unarchive",
            "uninstall",
            "purge",
        ]
    )]
    pub verify: bool,

    /// List anchored registry backups (with SHA-256 verification) and Windows restore points
    #[arg(
        long,
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "rollback",
            "archive",
            "unarchive",
        ]
    )]
    pub backups: bool,

    /// Restore an anchored registry backup by ID (combine with --dry-run to verify without importing)
    #[arg(
        long,
        value_name = "BACKUP_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "archive",
            "unarchive",
        ]
    )]
    pub rollback: Option<String>,

    /// Hide an issue ID from future scans, health scores, and repairs
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "unarchive",
        ]
    )]
    pub archive: Option<String>,

    /// Stop hiding a previously archived issue ID
    #[arg(
        long,
        value_name = "ISSUE_ID",
        conflicts_with_all = [
            "status",
            "show",
            "list_modules",
            "history",
            "last",
            "fix",
            "backups",
            "rollback",
            "archive",
        ]
    )]
    pub unarchive: Option<String>,

    /// How the scheduled task of a version up to 1.1 starts WinMedic. There is no background scan any more: the run removes that task and ends.
    #[arg(long, hide = true, exclusive = true)]
    pub helper: bool,

    /// Remove what a version up to 1.1 may have registered with Windows (its background scan task). Run this before deleting winmedic.exe. Settings, logs and registry backups stay unless --purge is given.
    #[arg(
        long,
        conflicts_with_all = [
            "scan_flow",
            "agent_cmd",
            "dry_run",
            "json",
            "redact",
            "no_vss",
            "allow_high_risk",
            "verify",
            "last",
        ]
    )]
    pub uninstall: bool,

    /// With --uninstall: also delete %ProgramData%\WinMedic (settings, logs, reports, and registry backups) and HKLM\SOFTWARE\WinMedic (the registry backups a rollback needs)
    #[arg(
        long,
        requires = "uninstall",
        conflicts_with_all = [
            "scan_flow",
            "agent_cmd",
            "dry_run",
            "json",
            "redact",
            "no_vss",
            "allow_high_risk",
            "verify",
            "last",
        ]
    )]
    pub purge: bool,

    /// Diagnose (and with --auto-fix or --dry-run, repair) an offline Windows installation (e.g. D:\Windows from WinRE or a recovery USB stick)
    #[arg(
        long,
        value_name = "WINDOWS_DIR",
        conflicts_with_all = ["only", "skip", "uninstall", "purge"]
    )]
    pub offline: Option<PathBuf>,
}

/// Read-only inspection subcommands (no Administrator elevation required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectCommand {
    Status,
    Show { issue_id: String },
    ListModules,
    History { last: Option<usize> },
}

/// Execution mode for targeted `--fix` commands.
///
/// Separates dry-run preview from live repair flags (`--no-vss`,
/// `--allow-high-risk`, `--verify`) so conflicting combinations cannot be
/// constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetedFixMode {
    DryRun,
    Live {
        no_vss: bool,
        allow_high_risk: bool,
        verify: bool,
    },
}

/// Resolved targeted repair command (`--fix`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetedFixCommand {
    pub raw_fix_ids: Vec<String>,
    pub mode: TargetedFixMode,
    pub output: OutputOptions,
}

/// Safety management subcommands (`--backups`, `--rollback`, `--archive`, `--unarchive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyCommand {
    Backups,
    Rollback { backup_id: String, dry_run: bool },
    Archive { issue_id: String },
    Unarchive { issue_id: String },
}

/// Target of a headless scan/auto-fix/dry-run invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTarget {
    Online { filter: Option<ModuleFilter> },
    Offline { windows_dir: PathBuf },
}

/// Action performed by a headless scan/auto-fix/dry-run invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanAction {
    ScanOnly,
    AutoFix { no_vss: bool },
    DryRun,
}

/// Resolved headless scan/auto-fix/dry-run command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCommand {
    pub target: ScanTarget,
    pub action: ScanAction,
    pub output_report: Option<PathBuf>,
    pub output_ai: Option<PathBuf>,
    pub output: OutputOptions,
}

impl ScanCommand {
    /// Whether this scan flow runs repairs (live or simulated).
    pub fn runs_repairs(&self) -> bool {
        matches!(self.action, ScanAction::AutoFix { .. } | ScanAction::DryRun)
    }

    /// Whether this scan flow runs in simulation (`--dry-run`) mode.
    pub fn is_dry_run(&self) -> bool {
        matches!(self.action, ScanAction::DryRun)
    }

    /// Whether `--no-vss` was specified for live auto-fix repairs.
    pub fn no_vss(&self) -> bool {
        matches!(self.action, ScanAction::AutoFix { no_vss: true })
    }
}

/// Resolved, validated WinMedic CLI command.
///
/// Built once from [`CliArgs`] via [`CliCommand::resolve`]. All downstream
/// dispatch, privilege gating, and crash-log mode naming match exhaustively on
/// this enum rather than re-checking flat booleans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// No CLI arguments: launch the desktop GUI window.
    Gui,
    /// Retired v1.1 background scheduled task helper (`--helper`).
    Helper,
    /// Remove legacy WinMedic registrations, optionally purging data/anchors.
    Uninstall { purge: bool },
    /// Read-only inspection commands (can run without Administrator rights).
    Inspect {
        command: InspectCommand,
        output: OutputOptions,
    },
    /// Targeted single- or multi-ID repair (`--fix`).
    Fix(TargetedFixCommand),
    /// Registry backup inspection, rollback, and finding archive commands.
    Safety {
        command: SafetyCommand,
        output: OutputOptions,
    },
    /// Online or offline diagnostic scan / auto-fix / dry-run flow.
    Scan(ScanCommand),
}

impl CliCommand {
    /// Validate every flag interaction once and resolve raw [`CliArgs`] into a
    /// typed [`CliCommand`].
    pub fn resolve(args: CliArgs) -> Result<Self, String> {
        let output = OutputOptions {
            json: args.json,
            redact: args.redact,
        };

        let agent_count = [
            args.status,
            args.show.is_some(),
            args.list_modules,
            args.history,
            !args.fix.is_empty(),
            args.backups,
            args.rollback.is_some(),
            args.archive.is_some(),
            args.unarchive.is_some(),
        ]
        .into_iter()
        .filter(|&active| active)
        .count();

        let has_scan_flow = args.scan
            || args.auto_fix
            || args.offline.is_some()
            || args.only.is_some()
            || args.skip.is_some()
            || args.output.is_some()
            || args.output_ai.is_some();

        let has_any_non_helper = agent_count > 0
            || has_scan_flow
            || args.uninstall
            || args.purge
            || args.dry_run
            || args.json
            || args.redact
            || args.no_vss
            || args.allow_high_risk
            || args.verify
            || args.last.is_some();

        if args.helper {
            if has_any_non_helper {
                return Err("--helper cannot be combined with any other flags.".to_string());
            }
            return Ok(Self::Helper);
        }

        if args.purge && !args.uninstall {
            return Err("--purge requires --uninstall.".to_string());
        }

        let has_any_non_uninstall = agent_count > 0
            || has_scan_flow
            || args.dry_run
            || args.json
            || args.redact
            || args.no_vss
            || args.allow_high_risk
            || args.verify
            || args.last.is_some();

        if args.uninstall {
            if has_any_non_uninstall {
                return Err(
                    "--uninstall and --purge cannot be combined with other headless flags."
                        .to_string(),
                );
            }
            return Ok(Self::Uninstall { purge: args.purge });
        }

        if agent_count > 1 {
            return Err(
                "Only one inspection, targeted-repair, backup, rollback, or archive command may be used at a time."
                    .to_string(),
            );
        }
        if agent_count > 0 && has_scan_flow {
            return Err(
                "Scan/auto-fix/offline/filter/output flags cannot be combined with --status, --show, --list-modules, --history, --fix, --backups, --rollback, --archive, or --unarchive."
                    .to_string(),
            );
        }
        if args.last.is_some() && !args.history {
            return Err("--last requires --history.".to_string());
        }
        if args.no_vss && ((!args.auto_fix && args.fix.is_empty()) || args.dry_run) {
            return Err(
                "--no-vss requires --auto-fix or --fix and cannot be used with --dry-run."
                    .to_string(),
            );
        }
        if (args.allow_high_risk || args.verify) && (args.fix.is_empty() || args.dry_run) {
            return Err(
                "--allow-high-risk and --verify require --fix and cannot be used with --dry-run."
                    .to_string(),
            );
        }

        if args.status {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Inspect {
                command: InspectCommand::Status,
                output,
            });
        }
        if let Some(issue_id) = args.show {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Inspect {
                command: InspectCommand::Show { issue_id },
                output,
            });
        }
        if args.list_modules {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Inspect {
                command: InspectCommand::ListModules,
                output,
            });
        }
        if args.history {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Inspect {
                command: InspectCommand::History { last: args.last },
                output,
            });
        }
        if !args.fix.is_empty() {
            let mode = if args.dry_run {
                TargetedFixMode::DryRun
            } else {
                TargetedFixMode::Live {
                    no_vss: args.no_vss,
                    allow_high_risk: args.allow_high_risk,
                    verify: args.verify,
                }
            };
            return Ok(Self::Fix(TargetedFixCommand {
                raw_fix_ids: args.fix,
                mode,
                output,
            }));
        }
        if args.backups {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Safety {
                command: SafetyCommand::Backups,
                output,
            });
        }
        if let Some(backup_id) = args.rollback {
            return Ok(Self::Safety {
                command: SafetyCommand::Rollback {
                    backup_id,
                    dry_run: args.dry_run,
                },
                output,
            });
        }
        if let Some(issue_id) = args.archive {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Safety {
                command: SafetyCommand::Archive { issue_id },
                output,
            });
        }
        if let Some(issue_id) = args.unarchive {
            if args.dry_run {
                return Err(dry_run_conflict_err());
            }
            return Ok(Self::Safety {
                command: SafetyCommand::Unarchive { issue_id },
                output,
            });
        }

        // Neither helper, uninstall, nor an agent command was requested.
        if !has_scan_flow && !args.dry_run && !args.json && !args.redact {
            return Ok(Self::Gui);
        }

        let target = match (args.offline, args.only, args.skip) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                return Err("--only and --skip cannot be used with --offline.".to_string());
            }
            (None, Some(_), Some(_)) => {
                return Err("--only and --skip cannot be used together.".to_string());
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

    /// Whether this command can run without Administrator rights.
    pub fn is_read_only_inspection(&self) -> bool {
        matches!(self, Self::Inspect { .. })
    }

    /// Whether this command requires Administrator rights.
    pub fn requires_admin(&self) -> bool {
        !self.is_read_only_inspection()
    }

    /// Whether this command runs in the console rather than opening the GUI
    /// window (used when reporting missing Administrator rights).
    pub fn uses_console(&self) -> bool {
        !matches!(self, Self::Gui)
    }

    /// Whether this command runs headless (everything except the desktop GUI
    /// and `--uninstall`).
    pub fn is_headless(&self) -> bool {
        !matches!(self, Self::Gui | Self::Uninstall { .. })
    }

    /// Whether a repair pass (live or simulated) runs for this command.
    pub fn runs_repairs(&self) -> bool {
        match self {
            Self::Fix(_) => true,
            Self::Scan(scan) => scan.runs_repairs(),
            Self::Gui
            | Self::Helper
            | Self::Uninstall { .. }
            | Self::Inspect { .. }
            | Self::Safety { .. } => false,
        }
    }

    /// How this run was started, as recorded in crash logs.
    pub fn crash_mode(&self) -> &'static str {
        match self {
            Self::Gui => "window",
            Self::Helper => "helper",
            Self::Uninstall { .. } => "--uninstall",
            Self::Inspect { command, .. } => match command {
                InspectCommand::Status => "--status",
                InspectCommand::Show { .. } => "--show",
                InspectCommand::ListModules => "--list-modules",
                InspectCommand::History { .. } => "--history",
            },
            Self::Fix(fix) => match fix.mode {
                TargetedFixMode::DryRun => "--dry-run --fix",
                TargetedFixMode::Live { .. } => "--fix",
            },
            Self::Safety { command, .. } => match command {
                SafetyCommand::Backups => "--backups",
                SafetyCommand::Rollback { dry_run: true, .. } => "--dry-run --rollback",
                SafetyCommand::Rollback { dry_run: false, .. } => "--rollback",
                SafetyCommand::Archive { .. } => "--archive",
                SafetyCommand::Unarchive { .. } => "--unarchive",
            },
            Self::Scan(scan) => match (&scan.target, scan.action) {
                (ScanTarget::Offline { .. }, _) => "--offline",
                (_, ScanAction::AutoFix { .. }) => "--auto-fix",
                (_, ScanAction::DryRun) => "--dry-run",
                (_, ScanAction::ScanOnly) => "--scan",
            },
        }
    }
}

fn dry_run_conflict_err() -> String {
    "--dry-run can only be used with scan/auto-fix/offline previews, --fix, or --rollback."
        .to_string()
}

impl CliArgs {
    /// Resolve these raw flags once into a typed [`CliCommand`].
    pub fn resolve(self) -> Result<CliCommand, String> {
        CliCommand::resolve(self)
    }

    /// Read-only inspection commands that do not mutate Windows or require elevation.
    pub fn is_read_only_inspection(&self) -> bool {
        CliCommand::resolve(self.clone()).is_ok_and(|cmd| cmd.is_read_only_inspection())
    }

    /// Anything that runs headless without opening the GUI window (excluding
    /// `--uninstall`, which prints to console on its own path).
    pub fn is_headless(&self) -> bool {
        match CliCommand::resolve(self.clone()) {
            Ok(cmd) => cmd.is_headless(),
            // Defensive: invalid non-uninstall hand-built combinations still
            // stay off the GUI path so they fail closed on the CLI path.
            Err(_) => !self.uninstall && !self.purge,
        }
    }

    /// Whether a repair pass (real or simulated) should run.
    pub fn runs_repairs(&self) -> bool {
        CliCommand::resolve(self.clone()).is_ok_and(|cmd| cmd.runs_repairs())
    }
}

/// How this run was started, as a crash log says it.
pub fn crash_mode(args: &CliArgs) -> &'static str {
    CliCommand::resolve(args.clone()).map_or("--scan", |cmd| cmd.crash_mode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::exit_code;

    fn parse(args: &[&str]) -> Result<CliArgs, clap::Error> {
        CliArgs::try_parse_from(std::iter::once("winmedic").chain(args.iter().copied()))
    }

    #[test]
    fn canonical_issue_id_validator_table() {
        let max_valid = "a".repeat(MAX_ISSUE_ID_LEN);
        let too_long = "a".repeat(MAX_ISSUE_ID_LEN + 1);

        let single_cases: &[(&str, &str, bool)] = &[
            ("simple", "net_dns_failure", true),
            ("mixed_punct", "storage-disk.0_WARN", true),
            ("exact_max_len", max_valid.as_str(), true),
            ("exceeds_max_len", too_long.as_str(), false),
            ("empty", "", false),
            ("whitespace_only", "   ", false),
            ("leading_space", " net_dns", false),
            ("trailing_space", "net_dns ", false),
            ("inner_space", "net dns", false),
            ("leading_dash", "-flag", false),
            ("dot", ".", false),
            ("dotdot", "..", false),
            ("leading_dot", ".hidden", false),
            ("trailing_dot", "trailing.", false),
            ("double_dot", "a..b", false),
            ("parent_traversal", "../escape", false),
            ("backslash", r"a\b", false),
            ("slash", "a/b", false),
            ("colon", "a:b", false),
            ("semicolon", "a;b", false),
            ("nul_byte", "a\0b", false),
            ("non_ascii", "net_ü_1", false),
        ];

        for &(case, input, expected_ok) in single_cases {
            assert_eq!(
                validate_issue_id(input).is_ok(),
                expected_ok,
                "single issue ID case '{case}' ({input:?})"
            );
        }

        let list_ok: &[(&[&str], &[&str])] = &[
            (&["net_dns_failure"], &["net_dns_failure"]),
            (
                &[
                    "net_dns_failure, clock_offset",
                    "NET_DNS_FAILURE",
                    "id-1.ok",
                ],
                &["net_dns_failure", "clock_offset", "id-1.ok"],
            ),
        ];
        for &(input, expected) in list_ok {
            assert_eq!(parse_issue_id_list(input).unwrap(), expected);
        }

        let list_err: &[(&str, &[&str])] = &[
            ("empty_slice", &[]),
            ("empty_str", &[""]),
            ("blank_comma", &[" , "]),
            ("empty_middle", &["a,,b"]),
            ("trailing_comma", &["a,"]),
            ("leading_comma", &[",a"]),
            ("invalid_segment", &["valid_1", "../bad"]),
            ("too_long_segment", &[too_long.as_str()]),
        ];
        for &(case, input) in list_err {
            assert!(
                parse_issue_id_list(input).is_err(),
                "issue ID list case '{case}' ({input:?})"
            );
        }
    }

    #[test]
    fn cli_command_resolve_covers_all_modes_and_exhaustive_properties() {
        type ResolveCase<'a> = (
            &'a str,
            &'a [&'a str],
            CliCommand,
            bool,
            bool,
            bool,
            &'a str,
        );
        let cases: &[ResolveCase<'_>] = &[
            ("gui", &[], CliCommand::Gui, true, false, false, "window"),
            (
                "helper",
                &["--helper"],
                CliCommand::Helper,
                true,
                true,
                false,
                "helper",
            ),
            (
                "uninstall",
                &["--uninstall"],
                CliCommand::Uninstall { purge: false },
                true,
                true,
                false,
                "--uninstall",
            ),
            (
                "uninstall_purge",
                &["--uninstall", "--purge"],
                CliCommand::Uninstall { purge: true },
                true,
                true,
                false,
                "--uninstall",
            ),
            (
                "status",
                &["--status", "--json", "--redact"],
                CliCommand::Inspect {
                    command: InspectCommand::Status,
                    output: OutputOptions {
                        json: true,
                        redact: true,
                    },
                },
                false,
                true,
                false,
                "--status",
            ),
            (
                "show",
                &["--show", "net_dns_failure"],
                CliCommand::Inspect {
                    command: InspectCommand::Show {
                        issue_id: "net_dns_failure".to_string(),
                    },
                    output: OutputOptions::default(),
                },
                false,
                true,
                false,
                "--show",
            ),
            (
                "list_modules",
                &["--list-modules", "--json"],
                CliCommand::Inspect {
                    command: InspectCommand::ListModules,
                    output: OutputOptions {
                        json: true,
                        redact: false,
                    },
                },
                false,
                true,
                false,
                "--list-modules",
            ),
            (
                "history_last",
                &["--history", "--last", "5", "--redact"],
                CliCommand::Inspect {
                    command: InspectCommand::History { last: Some(5) },
                    output: OutputOptions {
                        json: false,
                        redact: true,
                    },
                },
                false,
                true,
                false,
                "--history",
            ),
            (
                "fix_live",
                &[
                    "--fix",
                    "a",
                    "--fix",
                    "b,c",
                    "--no-vss",
                    "--allow-high-risk",
                    "--verify",
                    "--json",
                    "--redact",
                ],
                CliCommand::Fix(TargetedFixCommand {
                    raw_fix_ids: vec!["a".to_string(), "b,c".to_string()],
                    mode: TargetedFixMode::Live {
                        no_vss: true,
                        allow_high_risk: true,
                        verify: true,
                    },
                    output: OutputOptions {
                        json: true,
                        redact: true,
                    },
                }),
                true,
                true,
                true,
                "--fix",
            ),
            (
                "fix_dry_run",
                &["--dry-run", "--fix", "a,b"],
                CliCommand::Fix(TargetedFixCommand {
                    raw_fix_ids: vec!["a,b".to_string()],
                    mode: TargetedFixMode::DryRun,
                    output: OutputOptions::default(),
                }),
                true,
                true,
                true,
                "--dry-run --fix",
            ),
            (
                "backups",
                &["--backups", "--json"],
                CliCommand::Safety {
                    command: SafetyCommand::Backups,
                    output: OutputOptions {
                        json: true,
                        redact: false,
                    },
                },
                true,
                true,
                false,
                "--backups",
            ),
            (
                "rollback_dry",
                &["--dry-run", "--rollback", "reg_1.reg", "--redact"],
                CliCommand::Safety {
                    command: SafetyCommand::Rollback {
                        backup_id: "reg_1.reg".to_string(),
                        dry_run: true,
                    },
                    output: OutputOptions {
                        json: false,
                        redact: true,
                    },
                },
                true,
                true,
                false,
                "--dry-run --rollback",
            ),
            (
                "archive",
                &["--archive", "net_dns"],
                CliCommand::Safety {
                    command: SafetyCommand::Archive {
                        issue_id: "net_dns".to_string(),
                    },
                    output: OutputOptions::default(),
                },
                true,
                true,
                false,
                "--archive",
            ),
            (
                "unarchive",
                &["--unarchive", "net_dns"],
                CliCommand::Safety {
                    command: SafetyCommand::Unarchive {
                        issue_id: "net_dns".to_string(),
                    },
                    output: OutputOptions::default(),
                },
                true,
                true,
                false,
                "--unarchive",
            ),
            (
                "scan_only_filtered",
                &[
                    "--scan",
                    "--only",
                    "network, storage",
                    "--output",
                    "out.html",
                ],
                CliCommand::Scan(ScanCommand {
                    target: ScanTarget::Online {
                        filter: Some(ModuleFilter::Only(vec![
                            "network".to_string(),
                            "storage".to_string(),
                        ])),
                    },
                    action: ScanAction::ScanOnly,
                    output_report: Some(PathBuf::from("out.html")),
                    output_ai: None,
                    output: OutputOptions::default(),
                }),
                true,
                true,
                false,
                "--scan",
            ),
            (
                "autofix_skip",
                &["--auto-fix", "--no-vss", "--skip", "tweaks"],
                CliCommand::Scan(ScanCommand {
                    target: ScanTarget::Online {
                        filter: Some(ModuleFilter::Skip(vec!["tweaks".to_string()])),
                    },
                    action: ScanAction::AutoFix { no_vss: true },
                    output_report: None,
                    output_ai: None,
                    output: OutputOptions::default(),
                }),
                true,
                true,
                true,
                "--auto-fix",
            ),
            (
                "offline_dry_run",
                &[
                    "--offline",
                    r"D:\Windows",
                    "--dry-run",
                    "--output-ai",
                    "ai.md",
                ],
                CliCommand::Scan(ScanCommand {
                    target: ScanTarget::Offline {
                        windows_dir: PathBuf::from(r"D:\Windows"),
                    },
                    action: ScanAction::DryRun,
                    output_report: None,
                    output_ai: Some(PathBuf::from("ai.md")),
                    output: OutputOptions::default(),
                }),
                true,
                true,
                true,
                "--offline",
            ),
        ];

        for (case, argv, expected, requires_admin, uses_console, runs_repairs, mode) in cases {
            let parsed = parse(argv).unwrap_or_else(|e| panic!("parse failed for {case}: {e}"));
            let resolved = CliCommand::resolve(parsed)
                .unwrap_or_else(|e| panic!("resolve failed for {case}: {e}"));
            assert_eq!(resolved, *expected, "{case}");
            assert_eq!(resolved.requires_admin(), *requires_admin, "{case}");
            assert_eq!(resolved.uses_console(), *uses_console, "{case}");
            assert_eq!(resolved.runs_repairs(), *runs_repairs, "{case}");
            assert_eq!(resolved.crash_mode(), *mode, "{case}");
        }
    }

    #[test]
    fn cli_command_resolve_rejects_hand_built_conflicts_and_clap_conflicts() {
        let base = || parse(&[]).unwrap();

        let hand_built: Vec<(&str, CliArgs)> = vec![
            (
                "helper_with_scan",
                CliArgs {
                    helper: true,
                    scan: true,
                    ..base()
                },
            ),
            (
                "purge_without_uninstall",
                CliArgs {
                    purge: true,
                    ..base()
                },
            ),
            (
                "uninstall_with_json",
                CliArgs {
                    uninstall: true,
                    json: true,
                    ..base()
                },
            ),
            (
                "two_agent_cmds",
                CliArgs {
                    status: true,
                    backups: true,
                    ..base()
                },
            ),
            (
                "agent_with_scan_flow",
                CliArgs {
                    fix: vec!["a".to_string()],
                    auto_fix: true,
                    ..base()
                },
            ),
            (
                "last_without_history",
                CliArgs {
                    last: Some(5),
                    ..base()
                },
            ),
            (
                "no_vss_without_repair",
                CliArgs {
                    no_vss: true,
                    scan: true,
                    ..base()
                },
            ),
            (
                "no_vss_with_dry_run",
                CliArgs {
                    auto_fix: true,
                    dry_run: true,
                    no_vss: true,
                    ..base()
                },
            ),
            (
                "verify_with_dry_run",
                CliArgs {
                    fix: vec!["a".to_string()],
                    dry_run: true,
                    verify: true,
                    ..base()
                },
            ),
            (
                "allow_high_risk_without_fix",
                CliArgs {
                    auto_fix: true,
                    allow_high_risk: true,
                    ..base()
                },
            ),
            (
                "dry_run_with_status",
                CliArgs {
                    status: true,
                    dry_run: true,
                    ..base()
                },
            ),
            (
                "dry_run_with_backups",
                CliArgs {
                    backups: true,
                    dry_run: true,
                    ..base()
                },
            ),
            (
                "dry_run_with_archive",
                CliArgs {
                    archive: Some("a".to_string()),
                    dry_run: true,
                    ..base()
                },
            ),
            (
                "only_and_skip",
                CliArgs {
                    only: Some("network".to_string()),
                    skip: Some("storage".to_string()),
                    ..base()
                },
            ),
            (
                "only_with_offline",
                CliArgs {
                    only: Some("network".to_string()),
                    offline: Some(PathBuf::from(r"D:\Windows")),
                    ..base()
                },
            ),
        ];

        for (case, args) in hand_built {
            assert!(
                CliCommand::resolve(args).is_err(),
                "expected resolve error for hand-built conflict '{case}'"
            );
        }

        // Verify clap also maps invalid invocations to USAGE (8).
        let err = parse(&["--status", "--scan"]).unwrap_err();
        assert_eq!(
            exit_code::from_command_line(err.use_stderr()),
            exit_code::USAGE
        );
    }
}
