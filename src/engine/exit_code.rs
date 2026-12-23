//! Process exit codes for headless / automation use.
//!
//! `winmedic.exe --scan` is meant to be callable from scripts, RMM agents and
//! CI pipelines, so the outcome has to be visible in `%ERRORLEVEL%` rather than
//! only in the printed report.

use crate::engine::issue::{Issue, Severity};

/// No open issues above informational level.
pub const OK: u8 = 0;
/// At least one unresolved warning.
pub const WARNINGS: u8 = 1;
/// At least one unresolved critical issue.
pub const CRITICAL: u8 = 2;
/// At least one repair, verification, or rollback failed.
pub const FIX_FAILED: u8 = 3;
/// WinMedic was started without Administrator privileges.
pub const NEEDS_ADMIN: u8 = 4;
/// WinMedic itself failed (I/O, task join, unreadable state/config, or report write failure).
pub const INTERNAL_ERROR: u8 = 5;
/// The run was aborted before finishing (Ctrl+C), so findings are incomplete.
pub const CANCELLED: u8 = 6;
/// At least one check could not run, so the findings are incomplete.
pub const INCOMPLETE: u8 = 7;
/// The command line was not understood or a targeted action was refused; nothing was changed.
pub const USAGE: u8 = 8;

/// The exit code of a command line clap did not turn into a run. `is_error`
/// is clap's `use_stderr`: false for `--help` and `--version`, which are
/// answered and are no failure.
pub fn from_command_line(is_error: bool) -> u8 {
    if is_error { USAGE } else { OK }
}

/// Derive an exit code from the state of the issue list.
///
/// `failed_fixes` is the number of repairs that were attempted and did not
/// succeed; it outranks the severity of what is left over, because a failed
/// repair is a WinMedic problem while a remaining finding is a system problem.
///
/// `failed_modules` is the number of modules whose check could not run. Their
/// findings are missing, so a clean list proves nothing about them: it outranks
/// the warnings and an all-clear, but not a critical finding, which is definite.
///
/// A check that finished and left a part unchecked
/// ([`crate::modules::DiagnosticModule::not_checked`]) is not counted: the
/// output and the JSON report say it, and the code stays what the findings
/// give (#337). A PC that cannot reach the time server, or whose component
/// store analysis runs out of time, would otherwise end every run with
/// [`INCOMPLETE`], and a script could no longer tell that from a check that
/// did not run at all.
pub fn from_issues(issues: &[Issue], failed_fixes: usize, failed_modules: usize) -> u8 {
    if failed_fixes > 0 {
        return FIX_FAILED;
    }

    let open = || issues.iter().filter(|i| !i.is_fixed);

    if open().any(|i| i.severity == Severity::Critical) {
        CRITICAL
    } else if failed_modules > 0 {
        INCOMPLETE
    } else if open().any(|i| i.severity == Severity::Warning) {
        WARNINGS
    } else {
        OK
    }
}

/// The exit code of a run whose `--output` report could not be written.
///
/// It was whatever the findings gave, 0 on a clean PC: a script saw success
/// and had no report. A failed repair and a cancelled run still say so, since
/// they are the more urgent news; everything else becomes
/// [`INTERNAL_ERROR`], the code for WinMedic's own I/O failing.
pub fn without_report(code: u8) -> u8 {
    match code {
        FIX_FAILED | CANCELLED => code,
        _ => INTERNAL_ERROR,
    }
}

/// One-line explanation of a code, printed at the end of a headless run.
pub fn describe(code: u8) -> &'static str {
    match code {
        OK => "No open issues above informational level.",
        WARNINGS => "Open warnings present.",
        CRITICAL => "Open critical issues present.",
        FIX_FAILED => "At least one repair failed.",
        NEEDS_ADMIN => "WinMedic needs Administrator privileges.",
        INTERNAL_ERROR => "Internal WinMedic error, or the report could not be written.",
        CANCELLED => "Run aborted - results are incomplete.",
        INCOMPLETE => "At least one check could not run, so the findings are incomplete.",
        USAGE => "The command line was not understood; nothing was run.",
        _ => "Unknown status.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;

    fn issue(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "storage",
            "Title",
            "Category",
            severity,
            RiskScore::Low,
            "Description",
            "Details",
            "Fix",
            vec!["Step".to_string()],
        )
    }

    #[test]
    fn a_command_line_that_was_not_understood_is_not_a_critical_finding() {
        assert_eq!(from_command_line(true), USAGE);
        assert_ne!(USAGE, CRITICAL);
        // --help and --version were answered.
        assert_eq!(from_command_line(false), OK);
    }

    #[test]
    fn a_report_that_was_not_written_is_not_a_clean_run() {
        for code in [OK, WARNINGS, CRITICAL, INCOMPLETE] {
            assert_eq!(without_report(code), INTERNAL_ERROR, "{code}");
        }
        assert_eq!(without_report(FIX_FAILED), FIX_FAILED);
        assert_eq!(without_report(CANCELLED), CANCELLED);
    }

    #[test]
    fn test_clean_system_is_zero() {
        assert_eq!(from_issues(&[], 0, 0), OK);
        assert_eq!(from_issues(&[issue("a", Severity::Info)], 0, 0), OK);
    }

    #[test]
    fn test_severity_mapping() {
        assert_eq!(
            from_issues(&[issue("a", Severity::Warning)], 0, 0),
            WARNINGS
        );
        assert_eq!(
            from_issues(&[issue("a", Severity::Critical)], 0, 0),
            CRITICAL
        );
        // The worst open severity wins.
        let mixed = vec![
            issue("a", Severity::Warning),
            issue("b", Severity::Critical),
        ];
        assert_eq!(from_issues(&mixed, 0, 0), CRITICAL);
    }

    #[test]
    fn test_fixed_issues_do_not_count() {
        let mut issues = vec![issue("a", Severity::Critical)];
        issues[0].is_fixed = true;
        assert_eq!(from_issues(&issues, 0, 0), OK);
    }

    #[test]
    fn test_failed_fix_outranks_severity() {
        let mut issues = vec![issue("a", Severity::Critical)];
        issues[0].is_fixed = true;
        assert_eq!(from_issues(&issues, 1, 0), FIX_FAILED);
    }

    #[test]
    fn test_failed_module_is_incomplete() {
        // Nothing else is open, so the missing check is the only news.
        assert_eq!(from_issues(&[], 0, 1), INCOMPLETE);
        assert_eq!(from_issues(&[issue("a", Severity::Info)], 0, 1), INCOMPLETE);
        // Several failed modules are still one code.
        assert_eq!(from_issues(&[], 0, 3), INCOMPLETE);
    }

    #[test]
    fn test_incomplete_ranks_between_critical_and_warnings() {
        // A critical finding is definite, so it still wins over a missing check.
        let critical = [issue("a", Severity::Critical)];
        assert_eq!(from_issues(&critical, 0, 1), CRITICAL);
        // A missing check outranks a warning.
        let warning = [issue("a", Severity::Warning)];
        assert_eq!(from_issues(&warning, 0, 1), INCOMPLETE);
    }

    #[test]
    fn test_failed_fix_outranks_incomplete() {
        assert_eq!(from_issues(&[], 1, 1), FIX_FAILED);
        assert_eq!(
            from_issues(&[issue("a", Severity::Critical)], 1, 1),
            FIX_FAILED
        );
    }

    #[test]
    fn test_fixed_issues_do_not_count_against_incomplete() {
        let mut issues = vec![issue("a", Severity::Critical)];
        issues[0].is_fixed = true;
        assert_eq!(from_issues(&issues, 0, 1), INCOMPLETE);
    }
}
