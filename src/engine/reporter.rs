use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::{ScanDiff, SnapshotIssue};
use crate::safety::audit::AuditEntry;
use colored::*;
use std::path::Path;

pub struct DiagnosticReporter;

/// The ASCII punctuation that CommonMark or GFM gives a meaning somewhere in a
/// line: escapes, code spans, emphasis, links and images, raw HTML, entities,
/// table cells, strikethrough, and the markers that open a block at the start
/// of a line (headings, lists, quotes, rules, fences, setext underlines). `$`
/// is here too, because GitHub reads a pair of them as math.
const MD_SPECIAL: &[char] = &[
    '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|', '<', '>', '&',
    '~', '=', '$',
];

/// The line breaks a value must not carry into a table row, heading or list item.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// Collapse every run of line breaks into a single space so values stay on
/// the Markdown line (heading, list item, or table row) they are written into.
fn flatten_line_breaks(value: &str) -> String {
    value
        .split(is_line_break)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Length of the longest consecutive run of backticks in `content`.
fn max_backtick_run(content: &str) -> usize {
    let mut longest = 0;
    let mut run = 0;
    for c in content.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    longest
}

/// Hostname placeholder emitted in diagnostic reports when privacy redaction
/// (`--redact`) is active.
pub const REDACTED_HOSTNAME: &str = "<computer>";

/// Input data for rendering or saving a diagnostic report.
pub struct ReportInput<'a> {
    pub issues: &'a [Issue],
    pub health_score: u8,
    pub audit_entries: &'a [AuditEntry],
    pub archived: usize,
    pub not_checked: &'a [String],
    pub scan_diff: Option<&'a ScanDiff>,
    /// Optional hostname override (e.g. `Some(REDACTED_HOSTNAME)` under
    /// `--redact`). Uses [`report_hostname`] when `None`.
    pub hostname: Option<&'a str>,
}

/// Machine hostname shown in diagnostic reports.
fn report_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows PC".to_string())
}

fn effective_hostname(override_host: Option<&str>) -> String {
    match override_host {
        Some(host) => host.to_string(),
        None => report_hostname(),
    }
}

/// Escape a value for Markdown text outside a code block: a heading, a list
/// item, a paragraph or a table cell. Every character in `MD_SPECIAL` is
/// backslash-escaped, so the value stays text, and each run of line breaks
/// becomes one space, so the value stays on the line it was written on.
fn escape_md(value: &str) -> String {
    let flat = flatten_line_breaks(value);
    let mut escaped = String::with_capacity(flat.len());
    for c in flat.chars() {
        if MD_SPECIAL.contains(&c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// What a report says of a finding, decided as the window decides it: a
/// repair that succeeded but waits for Windows to restart is neither fixed
/// nor open, and the window marks it "Restart". One that found nothing to
/// remove is settled like a fixed one, but did not fix anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Fixed,
    NothingToRemove,
    Restart,
    Failed,
    Advice,
    Open,
}

impl Status {
    pub(super) fn of(issue: &Issue) -> Self {
        if issue.nothing_to_remove.is_some() {
            Self::NothingToRemove
        } else if issue.is_fixed {
            Self::Fixed
        } else if issue.is_reboot_pending {
            Self::Restart
        } else if issue.fix_error.is_some() {
            Self::Failed
        } else if issue.advice_only {
            Self::Advice
        } else {
            Self::Open
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Fixed => "FIXED",
            Self::NothingToRemove => "NOTHING TO REMOVE",
            Self::Restart => "RESTART",
            Self::Failed => "FAILED",
            Self::Advice => "ADVICE",
            Self::Open => "OPEN",
        }
    }
}

/// How many findings are fixed, how many wait for the restart, and how many
/// are open: everything else. Like the window, the fixed ones include those
/// whose repair found nothing to remove.
pub(super) fn status_counts(issues: &[Issue]) -> (usize, usize, usize) {
    let (mut fixed, mut restart) = (0, 0);
    for issue in issues {
        match Status::of(issue) {
            Status::Fixed | Status::NothingToRemove => fixed += 1,
            Status::Restart => restart += 1,
            _ => {}
        }
    }
    (fixed, restart, issues.len() - fixed - restart)
}

/// The line a report adds when the user archived some of the findings.
pub(super) fn archived_note(archived: usize) -> Option<String> {
    match archived {
        0 => None,
        1 => Some("1 archived finding is not included.".to_string()),
        n => Some(format!("{n} archived findings are not included.")),
    }
}

/// A fenced code block holding `content`. The fence is one backtick longer
/// than the longest run inside the content (and never shorter than three), so
/// no line of the content can close the block early.
fn md_code_block(content: &str) -> String {
    let fence = "`".repeat((max_backtick_run(content) + 1).max(3));
    format!("{fence}\n{content}\n{fence}")
}

/// A CommonMark/GFM inline code span holding `content`.
///
/// Backslashes are literal inside code spans, so characters like `_` must NOT
/// be backslash-escaped. Instead, line breaks are flattened to spaces, the
/// opening/closing backtick fence is chosen one backtick longer than the
/// longest consecutive run of backticks in `content`, and a single padding
/// space is added on both sides whenever `content` starts or ends with a
/// backtick or both starts and ends with a space (CommonMark 0.31.2 §6.1).
fn md_inline_code(content: &str) -> String {
    let flat = flatten_line_breaks(content);
    let fence = "`".repeat(max_backtick_run(&flat) + 1);
    let starts_or_ends_with_backtick = flat.starts_with('`') || flat.ends_with('`');
    let all_spaces = !flat.is_empty() && flat.bytes().all(|b| b == b' ');
    let needs_pad = starts_or_ends_with_backtick
        || (flat.starts_with(' ') && flat.ends_with(' ') && !all_spaces);
    if needs_pad {
        format!("{fence} {flat} {fence}")
    } else {
        format!("{fence}{flat}{fence}")
    }
}

fn append_md_diff_list(md: &mut String, heading: &str, items: &[SnapshotIssue]) {
    if items.is_empty() {
        return;
    }
    md.push_str(&format!("**{heading}:**\n"));
    for item in items {
        md.push_str(&format!(
            "- {} ({})\n",
            escape_md(&item.title),
            md_inline_code(&item.id)
        ));
    }
    md.push('\n');
}

impl DiagnosticReporter {
    pub fn print_banner() {
        println!(
            "{}",
            r#"
  ██╗    ██╗██╗███╗   ██╗███╗   ███╗███████╗██████╗ ██╗ ██████╗
  ██║    ██║██║████╗  ██║████╗ ████║██╔════╝██╔══██╗██║██╔════╝
  ██║ █╗ ██║██║██╔██╗ ██║██╔████╔██║█████╗  ██║  ██║██║██║     
  ██║███╗██║██║██║╚██╗██║██║╚██╔╝██║██╔══╝  ██║  ██║██║██║     
  ╚███╔███╔╝██║██║ ╚████║██║ ╚═╝ ██║███████╗██████╔╝██║╚██████╗
   ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚═╝     ╚═╝╚══════╝╚═════╝ ╚═╝ ╚═════╝
          Healing Windows at 1 HP. Fast. Reliable. Easy.
"#
            .cyan()
            .bold()
        );
    }

    /// Print issues formatted in CLI console. `archived` findings are left
    /// out, and the report says how many. `not_checked` is what the scan left
    /// unchecked in checks that finished: said before the findings, so that
    /// "No issues found" is not read alone.
    pub fn print_cli_report(
        issues: &[Issue],
        health_score: u8,
        archived: usize,
        not_checked: &[String],
    ) {
        println!("\n{}", "═══ WINMEDIC DIAGNOSTIC REPORT ═══".cyan().bold());
        println!(
            "Overall health score: {}/100",
            if health_score >= 80 {
                format!("{}", health_score).green().bold()
            } else if health_score >= 50 {
                format!("{}", health_score).yellow().bold()
            } else {
                format!("{}", health_score).red().bold()
            }
        );
        println!("Issues found: {}", issues.len());
        if let Some(note) = archived_note(archived) {
            println!("{note}");
        }
        for note in not_checked {
            println!("{} {note}", "[!]".yellow().bold());
        }
        println!();

        if issues.is_empty() {
            println!(
                "{}",
                "No issues found. Your system is in excellent shape."
                    .green()
                    .bold()
            );
            return;
        }

        for (idx, issue) in issues.iter().enumerate() {
            let sev_str = match issue.severity {
                Severity::Critical => "[CRITICAL]".red().bold(),
                Severity::Warning => "[WARNING]".yellow().bold(),
                Severity::Info => "[INFO]".cyan(),
            };

            let status_str = match Status::of(issue) {
                Status::Fixed => "[FIXED]".green().bold(),
                Status::NothingToRemove => "[NOTHING TO REMOVE]".green().bold(),
                Status::Restart => "[RESTART]".yellow().bold(),
                Status::Failed => "[FAILED]".red().bold(),
                Status::Advice => "[ADVICE]".white(),
                Status::Open => "[OPEN]".white(),
            };

            println!(
                "{}. {} {} {} - {}",
                idx + 1,
                sev_str,
                status_str,
                issue.category.magenta().bold(),
                issue.title.bold()
            );
            println!("   └─ {}", issue.description);
            println!("      Recommended fix: {}", issue.recommended_fix.green());
            println!();
        }
    }

    /// Generate JSON representation with metadata, findings, audit history, and
    /// an optional before/after [`ScanDiff`] when a previous scan snapshot
    /// existed. `not_checked` is empty after a scan that checked everything.
    pub fn to_json_with_diff(
        issues: &[Issue],
        health_score: u8,
        audit_entries: &[AuditEntry],
        not_checked: &[String],
        scan_diff: Option<&ScanDiff>,
    ) -> String {
        Self::render_json(&ReportInput {
            issues,
            health_score,
            audit_entries,
            archived: 0,
            not_checked,
            scan_diff,
            hostname: None,
        })
    }

    /// Generate JSON representation from [`ReportInput`], honoring any explicit
    /// hostname override (such as [`REDACTED_HOSTNAME`] under `--redact`).
    pub fn render_json(input: &ReportInput<'_>) -> String {
        #[derive(serde::Serialize)]
        struct Report<'a> {
            version: &'static str,
            timestamp: String,
            hostname: String,
            health_score: u8,
            issues_count: usize,
            issues: &'a [Issue],
            not_checked: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            scan_diff: Option<&'a ScanDiff>,
            audit_entries: &'a [AuditEntry],
        }

        let rep = Report {
            version: env!("CARGO_PKG_VERSION"),
            timestamp: chrono::Local::now().to_rfc3339(),
            hostname: effective_hostname(input.hostname),
            health_score: input.health_score,
            issues_count: input.issues.len(),
            issues: input.issues,
            not_checked: input.not_checked,
            scan_diff: input.scan_diff,
            audit_entries: input.audit_entries,
        };

        serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
    }

    /// Export report as Markdown, optionally including a before/after
    /// [`ScanDiff`] section. Every value that does not come from WinMedic
    /// itself is escaped for Markdown text, and the technical details are
    /// fenced, so no value can break a table, a heading or a list, or put
    /// markup into the page. The labels, counts and dates WinMedic writes stay
    /// readable as they are.
    pub fn to_markdown_with_diff(
        issues: &[Issue],
        health_score: u8,
        audit_entries: &[AuditEntry],
        archived: usize,
        not_checked: &[String],
        scan_diff: Option<&ScanDiff>,
    ) -> String {
        Self::render_markdown(&ReportInput {
            issues,
            health_score,
            audit_entries,
            archived,
            not_checked,
            scan_diff,
            hostname: None,
        })
    }

    /// Export report as Markdown from [`ReportInput`], honoring any explicit
    /// hostname override (such as [`REDACTED_HOSTNAME`] under `--redact`).
    pub fn render_markdown(input: &ReportInput<'_>) -> String {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let hostname = effective_hostname(input.hostname);

        let (crit_count, warn_count, info_count) = Severity::counts(input.issues);
        let (fixed_count, restart_count, open_count) = status_counts(input.issues);
        let waiting = if restart_count > 0 {
            format!(", {restart_count} waiting for a restart")
        } else {
            String::new()
        };

        let mut md = format!(
            "# WinMedic Diagnostic & System Report\n\n\
            - **System:** {}\n\
            - **Generated:** {}\n\
            - **Health score:** {}/100\n\
            - **Issues found:** {} (critical: {}, warnings: {}, informational: {})\n\
            - **Status:** {} fixed{}, {} open\n\n",
            escape_md(&hostname),
            timestamp,
            input.health_score,
            input.issues.len(),
            crit_count,
            warn_count,
            info_count,
            fixed_count,
            waiting,
            open_count
        );
        if let Some(note) = archived_note(input.archived) {
            md.push_str(&format!("{note}\n\n"));
        }
        for note in input.not_checked {
            md.push_str(&format!("**{}**\n\n", escape_md(note)));
        }
        if let Some(diff) = input.scan_diff {
            md.push_str("---\n\n## Changes Since Last Scan\n\n");
            md.push_str(&format!("{}\n\n", escape_md(&diff.summary_line())));
            append_md_diff_list(&mut md, "Resolved", &diff.resolved);
            append_md_diff_list(&mut md, "New findings", &diff.new);
        }
        md.push_str("---\n\n## Findings\n\n");

        if input.issues.is_empty() {
            md.push_str("**No issues found.** The system is in excellent shape.\n\n");
        } else {
            for (idx, issue) in input.issues.iter().enumerate() {
                let sev_str = issue.severity.badge();
                let status_str = format!("[{}]", Status::of(issue).label());

                md.push_str(&format!(
                    "### {}. {} [{}] {}\n\n\
                    - **Category:** {}\n\
                    - **Module:** {}\n\
                    - **Risk level:** {}\n\
                    - **Status:** {}\n\
                    - **Description:** {}\n\n\
                    **Technical details:**\n{}\n\n\
                    **Recommended fix:** {}\n\n",
                    idx + 1,
                    sev_str,
                    status_str,
                    escape_md(&issue.title),
                    escape_md(&issue.category),
                    escape_md(&issue.module_id),
                    issue.risk_score.badge(),
                    status_str,
                    escape_md(&issue.description),
                    md_code_block(&issue.technical_details),
                    escape_md(&issue.recommended_fix)
                ));

                if let Some(ref err) = issue.fix_error {
                    md.push_str(&format!("> **Repair error:** {}\n\n", escape_md(err)));
                }

                if !issue.fix_steps.is_empty() {
                    md.push_str("**Planned steps:**\n");
                    for (s_idx, step) in issue.fix_steps.iter().enumerate() {
                        md.push_str(&format!("{}. {}\n", s_idx + 1, escape_md(step)));
                    }
                    md.push('\n');
                }
            }
        }

        if !input.audit_entries.is_empty() {
            md.push_str("---\n\n## Audit & Repair Log\n\n");
            md.push_str("| Time | Action | Module | Title | Status | Details |\n");
            md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
            for entry in input.audit_entries {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    escape_md(&entry.timestamp),
                    escape_md(&entry.action_type),
                    escape_md(&entry.module_id),
                    escape_md(&entry.title),
                    escape_md(&entry.status),
                    escape_md(&entry.details)
                ));
            }
            md.push('\n');
        }

        md.push_str(&format!(
            "---\n*Generated with WinMedic v{}*\n",
            env!("CARGO_PKG_VERSION")
        ));

        md
    }

    /// Export report as a self-contained, responsive HTML file, optionally
    /// including the before/after [`ScanDiff`] section.
    pub fn to_html_with_diff(
        issues: &[Issue],
        health_score: u8,
        audit_entries: &[AuditEntry],
        archived: usize,
        not_checked: &[String],
        scan_diff: Option<&ScanDiff>,
    ) -> String {
        Self::render_html(&ReportInput {
            issues,
            health_score,
            audit_entries,
            archived,
            not_checked,
            scan_diff,
            hostname: None,
        })
    }

    /// Export report as HTML from [`ReportInput`], honoring any explicit
    /// hostname override (such as [`REDACTED_HOSTNAME`] under `--redact`).
    pub fn render_html(input: &ReportInput<'_>) -> String {
        let hostname = effective_hostname(input.hostname);
        super::reporter_html::render(input, &hostname)
    }

    /// The audit entries logged at or after `since` (`%Y-%m-%d %H:%M:%S`, the
    /// audit log's own format): what a report's own scan and repairs did.
    ///
    /// Handed the whole history, every report carried every scan and repair
    /// ever logged on the PC (16,767 entries and 3.4 MB on the development
    /// machine) - a record of the machine nobody meant to pass on with it.
    pub fn audit_since(entries: &[AuditEntry], since: &str) -> Vec<AuditEntry> {
        // Entries arrive in append order from the log: once the first entry
        // at or after `since` is reached, keep everything after it so entries
        // written during an autumn DST fallback hour are never dropped.
        match entries
            .iter()
            .position(|entry| crate::safety::audit::timestamp_ge(&entry.timestamp, since))
        {
            Some(first) => entries[first..].to_vec(),
            None => Vec::new(),
        }
    }

    /// Save report to `path` detecting format by extension (`.html`, `.md`,
    /// `.json`), optionally including a before/after [`ScanDiff`].
    ///
    /// The HTML and Markdown reports say how many `archived` findings they
    /// leave out; the JSON report is for scripts and stays as it was. All
    /// three say what the scan left unchecked (`not_checked`): a report
    /// without it reads as a clean scan (#337).
    ///
    /// The report is written beside its place and then renamed there, so a
    /// write that fails partway (a full disk, a share that went away) leaves
    /// the report of the last run as it was instead of an empty file.
    pub fn save_report_with_diff(
        path: &Path,
        issues: &[Issue],
        health_score: u8,
        audit_entries: &[AuditEntry],
        archived: usize,
        not_checked: &[String],
        scan_diff: Option<&ScanDiff>,
    ) -> std::io::Result<()> {
        Self::save_report(
            path,
            &ReportInput {
                issues,
                health_score,
                audit_entries,
                archived,
                not_checked,
                scan_diff,
                hostname: None,
            },
        )
    }

    /// Save report from [`ReportInput`] to `path`, detecting format by
    /// extension (`.html`, `.md`, `.json`) and honoring any explicit hostname
    /// override (such as [`REDACTED_HOSTNAME`] under `--redact`).
    pub fn save_report(path: &Path, input: &ReportInput<'_>) -> std::io::Result<()> {
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("html")
            .to_lowercase();

        let content = match extension.as_str() {
            "json" => Self::render_json(input),
            "md" | "markdown" => Self::render_markdown(input),
            _ => Self::render_html(input),
        };

        crate::utils::fs_stats::write_atomic_no_follow(path, content.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;

    fn sample_issues() -> Vec<Issue> {
        vec![
            Issue::new(
                "sys_sfc_corrupt",
                "system_integrity",
                "Corrupted system files found",
                "System integrity",
                Severity::Critical,
                RiskScore::Low,
                "SFC reported corrupted files.",
                "Errors found in CBS.log",
                "Run a DISM and SFC repair",
                vec!["DISM /Online /Cleanup-Image /RestoreHealth".to_string()],
            ),
            Issue::new(
                "storage_temp_bloat",
                "storage",
                "Temp files are using a lot of space",
                "Storage & Cleanup",
                Severity::Warning,
                RiskScore::Low,
                "1500 MB of temp files found.",
                "C:\\Windows\\Temp",
                "Clean up temp files safely",
                vec!["Clean up".to_string()],
            ),
        ]
    }

    #[test]
    fn test_to_json_validity() {
        let issues = sample_issues();
        let json = DiagnosticReporter::to_json_with_diff(&issues, 75, &[], &[], None);
        assert!(json.contains("sys_sfc_corrupt"));
        assert!(json.contains("\"health_score\": 75"));
    }

    #[test]
    fn test_to_markdown_contains_sections() {
        let issues = sample_issues();
        let md = DiagnosticReporter::to_markdown_with_diff(&issues, 65, &[], 0, &[], None);
        assert!(md.contains("# WinMedic Diagnostic & System Report"));
        assert!(md.contains("Corrupted system files found"));
        assert!(md.contains("65/100"));
    }

    #[test]
    fn test_to_html_contains_structure() {
        let issues = sample_issues();
        let html = DiagnosticReporter::to_html_with_diff(&issues, 80, &[], 0, &[], None);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("WinMedic Diagnostic Report"));
        assert!(html.contains("CRITICAL"));
        assert!(html.contains("Corrupted system files found"));
        assert!(!html.contains("Gesamte"), "a German label in the report");
    }

    /// The header carries the app icon itself, not a text stand-in for it.
    #[test]
    fn the_html_report_header_draws_the_logo() {
        let html = DiagnosticReporter::to_html_with_diff(&sample_issues(), 80, &[], 0, &[], None);
        let header = &html[html.find("<header>").unwrap()..html.find("</header>").unwrap()];
        assert!(header.contains("<svg"), "no logo in the header");
        assert!(header.contains(r#"viewBox="0 0 256 256""#));
        assert!(!header.contains("[+]"));
    }

    /// #337: a report of a scan that left a part unchecked read as a clean
    /// one. Every format says it, with the sentence shown as text.
    #[test]
    fn a_report_says_what_the_scan_left_unchecked() {
        let notes = ["The <store> was not checked: DISM's analysis | did not finish.".to_string()];

        let html = DiagnosticReporter::to_html_with_diff(&[], 100, &[], 0, &notes, None);
        assert!(html.contains("<strong>The &lt;store&gt; was not checked"));
        let md = DiagnosticReporter::to_markdown_with_diff(&[], 100, &[], 0, &notes, None);
        assert!(md.contains("**The "), "{md}");
        assert!(!md.contains("<store>"), "{md}");
        let json: serde_json::Value = serde_json::from_str(&DiagnosticReporter::to_json_with_diff(
            &[],
            100,
            &[],
            &notes,
            None,
        ))
        .unwrap();
        assert_eq!(json["not_checked"][0], notes[0]);

        // A scan that checked everything: nothing about it, and an empty list.
        assert!(
            !DiagnosticReporter::to_html_with_diff(&[], 100, &[], 0, &[], None)
                .contains("not checked")
        );
        assert!(
            !DiagnosticReporter::to_markdown_with_diff(&[], 100, &[], 0, &[], None)
                .contains("not checked")
        );
        let json: serde_json::Value = serde_json::from_str(&DiagnosticReporter::to_json_with_diff(
            &[],
            100,
            &[],
            &[],
            None,
        ))
        .unwrap();
        assert_eq!(json["not_checked"], serde_json::json!([]));
        assert_eq!(json["issues_count"], 0);
    }

    /// Archived findings are left out, and the report says how many; the
    /// JSON report stays as scripts know it.
    #[test]
    fn a_report_says_how_many_archived_findings_it_leaves_out() {
        let issues = sample_issues();
        let md = DiagnosticReporter::to_markdown_with_diff(&issues, 80, &[], 2, &[], None);
        assert!(
            md.contains("\n2 archived findings are not included.\n"),
            "{md}"
        );
        let html = DiagnosticReporter::to_html_with_diff(&issues, 80, &[], 1, &[], None);
        assert!(html.contains(">1 archived finding is not included.<"));

        for report in [
            DiagnosticReporter::to_markdown_with_diff(&issues, 80, &[], 0, &[], None),
            DiagnosticReporter::to_html_with_diff(&issues, 80, &[], 0, &[], None),
        ] {
            assert!(!report.contains("archived finding"));
        }
    }

    /// A finding as `run_repairs` leaves it after a repair that succeeded and
    /// needs Windows to restart: not fixed yet, unticked, no error.
    fn waiting_for_restart() -> Issue {
        let mut issue = sample_issues().remove(0);
        issue.requires_reboot = true;
        issue.is_reboot_pending = true;
        issue.is_selected = false;
        issue
    }

    #[test]
    fn a_repair_waiting_for_the_restart_is_not_open_in_the_markdown_report() {
        let issues = vec![waiting_for_restart(), sample_issues().remove(1)];
        let md = DiagnosticReporter::to_markdown_with_diff(&issues, 80, &[], 0, &[], None);
        assert!(
            md.contains("### 1. [!] CRITICAL [[RESTART]] Corrupted system files found"),
            "{md}"
        );
        assert!(md.contains("- **Status:** [RESTART]\n"));
        assert!(md.contains("### 2. [!] WARNING [[OPEN]] Temp files"));
        assert!(md.contains("- **Status:** 0 fixed, 1 waiting for a restart, 1 open\n"));
    }

    #[test]
    fn a_repair_waiting_for_the_restart_is_not_open_in_the_html_report() {
        let mut fixed = sample_issues().remove(1);
        fixed.is_fixed = true;
        let html = DiagnosticReporter::to_html_with_diff(
            &[waiting_for_restart(), fixed],
            80,
            &[],
            0,
            &[],
            None,
        );
        assert!(html.contains(r#"<span class="status-pill status-restart">RESTART</span>"#));
        assert!(html.contains(r#"<span class="status-pill status-fixed">FIXED</span>"#));
        assert!(!html.contains(">OPEN</span>"));
        assert!(html.contains(">Fixed / restart / open<"));
        assert!(html.contains(r#"<span class="val-warn">1</span> / 0</span>"#));
    }

    /// Without a repair waiting for the restart, the counts read as before.
    #[test]
    fn a_report_without_a_waiting_repair_counts_fixed_and_open() {
        let md = DiagnosticReporter::to_markdown_with_diff(&sample_issues(), 80, &[], 0, &[], None);
        assert!(md.contains("- **Status:** 0 fixed, 2 open\n"));
        let html = DiagnosticReporter::to_html_with_diff(&sample_issues(), 80, &[], 0, &[], None);
        assert!(html.contains(">Fixed / open<"));
        assert!(!html.contains("status-pill status-restart"));
        assert!(!html.contains("<span class=\"val-warn\">"));
    }

    /// A repair that found nothing to remove is reported as that, not as
    /// fixed (#228), and counts with the fixed ones, as in the window.
    #[test]
    fn a_repair_with_nothing_to_remove_is_reported_as_such() {
        let mut issues = sample_issues();
        issues[1].record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
            "Windows keeps both packages.".to_string(),
        )));

        let md = DiagnosticReporter::to_markdown_with_diff(&issues, 80, &[], 0, &[], None);
        assert!(
            md.contains("### 2. [!] WARNING [[NOTHING TO REMOVE]] Temp files"),
            "{md}"
        );
        assert!(md.contains("- **Status:** 1 fixed, 1 open\n"), "{md}");
        let html = DiagnosticReporter::to_html_with_diff(&issues, 80, &[], 0, &[], None);
        assert!(html.contains(r#"<span class="status-pill status-open">NOTHING TO REMOVE</span>"#));
        assert!(!html.contains(">FIXED</span>"));
    }

    #[test]
    fn a_report_that_cannot_be_written_is_an_error_and_a_saved_one_leaves_nothing_beside_it() {
        let dir =
            std::env::temp_dir().join(format!("winmedic_test_report_place_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let issues = sample_issues();

        // The folder cannot be made: its place is taken by a file.
        std::fs::write(dir.join("taken"), "a file").unwrap();
        let below_a_file = dir.join("taken").join("report.html");
        assert!(
            DiagnosticReporter::save_report_with_diff(
                &below_a_file,
                &issues,
                80,
                &[],
                0,
                &[],
                None,
            )
            .is_err()
        );

        // A second report replaces the first, and only the report is there.
        let report = dir.join("report.json");
        DiagnosticReporter::save_report_with_diff(&report, &issues, 80, &[], 0, &[], None).unwrap();
        DiagnosticReporter::save_report_with_diff(&report, &issues, 55, &[], 0, &[], None).unwrap();
        assert!(
            std::fs::read_to_string(&report)
                .unwrap()
                .contains("\"health_score\": 55")
        );
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["report.json", "taken"]);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_save_report_formats() {
        let temp_dir = std::env::temp_dir().join("winmedic_test_reports");
        let issues = sample_issues();

        let html_path = temp_dir.join("report.html");
        assert!(
            DiagnosticReporter::save_report_with_diff(&html_path, &issues, 80, &[], 0, &[], None)
                .is_ok()
        );
        assert!(
            std::fs::read_to_string(&html_path)
                .unwrap()
                .contains("<!DOCTYPE html>")
        );

        let md_path = temp_dir.join("report.md");
        assert!(
            DiagnosticReporter::save_report_with_diff(&md_path, &issues, 80, &[], 0, &[], None)
                .is_ok()
        );
        assert!(
            std::fs::read_to_string(&md_path)
                .unwrap()
                .contains("# WinMedic")
        );

        let json_path = temp_dir.join("report.json");
        assert!(
            DiagnosticReporter::save_report_with_diff(&json_path, &issues, 80, &[], 0, &[], None)
                .is_ok()
        );
        assert!(
            std::fs::read_to_string(&json_path)
                .unwrap()
                .contains("\"health_score\": 80")
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn a_report_carries_only_the_entries_of_its_own_run() {
        let entry = |timestamp: &str| AuditEntry {
            timestamp: timestamp.to_string(),
            action_type: "SCAN".to_string(),
            module_id: "engine".to_string(),
            title: "Scan".to_string(),
            status: "SUCCESS".to_string(),
            details: String::new(),
            duration_ms: None,
        };
        let history = [
            entry("2026-09-24 10:00:00"),
            entry("2026-09-26 11:59:59"),
            entry("2026-09-26 12:00:00"),
            entry("2026-09-26 12:03:10"),
        ];
        let run = DiagnosticReporter::audit_since(&history, "2026-09-26 12:00:00");
        assert_eq!(run, history[2..]);
    }

    /// One finding with the given title and technical details; the rest is fixed.
    fn finding(title: &str, technical_details: &str) -> Issue {
        Issue::new(
            "test_finding",
            "test_module",
            title,
            "Test category",
            Severity::Warning,
            RiskScore::Low,
            "A description.",
            technical_details,
            "A fix.",
            vec!["A step.".to_string()],
        )
    }

    fn audit_entry(title: &str, details: &str) -> AuditEntry {
        AuditEntry {
            timestamp: "2026-09-26 12:00:00".to_string(),
            action_type: "FIX".to_string(),
            module_id: "test_module".to_string(),
            title: title.to_string(),
            status: "FAILED".to_string(),
            details: details.to_string(),
            duration_ms: None,
        }
    }

    /// Splits `md` into the text outside its fenced code blocks and the blocks
    /// as (fence length, body). A block opens on a line of backticks and closes
    /// on the next line that is at least as long and holds nothing else, the
    /// way CommonMark reads a backtick fence.
    fn outside_and_blocks(md: &str) -> (String, Vec<(usize, String)>) {
        let mut outside = String::new();
        let mut blocks = Vec::new();
        let mut open: Option<(usize, Vec<&str>)> = None;
        for line in md.lines() {
            let only_backticks = !line.is_empty() && line.bytes().all(|b| b == b'`');
            match open.take() {
                Some((fence, body)) if only_backticks && line.len() >= fence => {
                    blocks.push((fence, body.join("\n")));
                }
                Some((fence, mut body)) => {
                    body.push(line);
                    open = Some((fence, body));
                }
                None if only_backticks && line.len() >= 3 => {
                    open = Some((line.len(), Vec::new()));
                }
                None => {
                    outside.push_str(line);
                    outside.push('\n');
                }
            }
        }
        assert!(open.is_none(), "a fenced code block is never closed");
        (outside, blocks)
    }

    /// How many `target` characters in `line` are not backslash-escaped.
    fn unescaped_count(line: &str, target: char) -> usize {
        let mut count = 0;
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                chars.next();
            } else if c == target {
                count += 1;
            }
        }
        count
    }

    /// Every table row outside the code blocks keeps the audit table's six
    /// columns: seven pipes that are not escaped.
    fn assert_table_rows_keep_their_columns(outside: &str) {
        for row in outside.lines().filter(|line| line.starts_with('|')) {
            assert_eq!(
                unescaped_count(row, '|'),
                7,
                "a table row changed its columns: {row}"
            );
        }
    }

    #[test]
    fn escape_md_escapes_markup_and_flattens_line_breaks() {
        assert_eq!(
            escape_md(r"a|b<c>&d*e_f`g[h](i)#j+k-l.m!n~o\p=q$r"),
            r"a\|b\<c\>\&d\*e\_f\`g\[h\]\(i\)\#j\+k\-l\.m\!n\~o\\p\=q\$r"
        );
        assert_eq!(escape_md("one\r\ntwo\n\n\u{2028}three"), "one two three");
        assert_eq!(escape_md("Plain text, 1 of 2"), "Plain text, 1 of 2");
    }

    #[test]
    fn md_code_block_fences_are_longer_than_any_backtick_run() {
        assert_eq!(md_code_block("plain"), "```\nplain\n```");
        assert_eq!(md_code_block("a ``` b"), "````\na ``` b\n````");
        assert_eq!(md_code_block("a ```` b ``"), "`````\na ```` b ``\n`````");
    }

    #[test]
    fn a_pipe_in_a_title_or_a_cell_does_not_add_a_column() {
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[finding("Cache | stale", "details")],
            60,
            &[audit_entry("Repair | retry", "two | cells")],
            0,
            &[],
            None,
        );
        let (outside, _) = outside_and_blocks(&md);
        assert_eq!(outside.lines().filter(|l| l.starts_with('|')).count(), 3);
        assert_table_rows_keep_their_columns(&outside);
        assert!(md.contains(r"### 1. [!] WARNING [[OPEN]] Cache \| stale"));
        assert!(md.contains(r"| Repair \| retry | FAILED | two \| cells |"));
    }

    #[test]
    fn a_fence_longer_than_any_backtick_run_in_the_details_holds_them() {
        let details = "before\n```\nmiddle\n````\nafter";
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[finding("Title", details)],
            60,
            &[],
            0,
            &[],
            None,
        );
        let (outside, blocks) = outside_and_blocks(&md);
        assert_eq!(blocks, vec![(5, details.to_string())]);
        assert!(outside.contains(r"**Recommended fix:** A fix\."));
    }

    #[test]
    fn a_tag_in_a_name_is_shown_as_text_not_markup() {
        let tag = "<img src=x onerror=alert(1)>";
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[finding(tag, "details")],
            60,
            &[audit_entry(tag, "details")],
            0,
            &[],
            None,
        );
        let (outside, _) = outside_and_blocks(&md);
        for line in outside.lines() {
            assert_eq!(
                unescaped_count(line, '<'),
                0,
                "a raw `<img` survives outside a code block: {line}"
            );
        }
        assert!(outside.contains(r"\<img src\=x onerror\=alert\(1\)\>"));
        assert_table_rows_keep_their_columns(&outside);
    }

    #[test]
    fn a_line_break_in_a_value_stays_on_its_line() {
        let mut issue = finding("Title", "details");
        issue.description = "first\n# not a heading\n| not a cell |".to_string();
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[issue],
            60,
            &[audit_entry("Title", "one\r\ntwo")],
            0,
            &[],
            None,
        );
        let (outside, _) = outside_and_blocks(&md);
        assert!(
            outside.contains("- **Description:** first \\# not a heading \\| not a cell \\|\n")
        );
        assert!(!outside.lines().any(|line| line.starts_with("# not")));
        assert!(outside.contains("| one two |"));
        assert_table_rows_keep_their_columns(&outside);
    }

    #[test]
    fn html_report_renders_cancelled_and_partial_audit_badges() {
        let mut cancelled = audit_entry("Scan", "stopped");
        cancelled.status = "CANCELLED".to_string();
        let mut partial = audit_entry("Scan", "1 failed");
        partial.status = "PARTIAL".to_string();

        let html =
            DiagnosticReporter::to_html_with_diff(&[], 100, &[cancelled, partial], 0, &[], None);
        assert!(html.contains("<span class=\"badge badge-warn\">CANCELLED</span>"));
        assert!(html.contains("<span class=\"badge badge-warn\">PARTIAL</span>"));
    }

    #[test]
    fn audit_since_preserves_entries_across_dst_fallback_hour() {
        let entry = |ts: &str| AuditEntry {
            timestamp: ts.to_string(),
            action_type: "FIX".to_string(),
            module_id: "engine".to_string(),
            title: ts.to_string(),
            status: "SUCCESS".to_string(),
            details: String::new(),
            duration_ms: None,
        };
        let history = [
            entry("2026-10-25 02:50:00"),
            entry("2026-10-25 02:58:00"),
            // Clock fell back from 03:00 -> 02:00 during the same run.
            entry("2026-10-25 02:05:00"),
        ];
        let run = DiagnosticReporter::audit_since(&history, "2026-10-25 02:55:00");
        assert_eq!(run.len(), 2);
        assert_eq!(run[0].timestamp, "2026-10-25 02:58:00");
        assert_eq!(run[1].timestamp, "2026-10-25 02:05:00");
    }

    #[test]
    fn reports_render_scan_diff_when_present_and_omit_when_absent() {
        use crate::engine::scan_diff::ScanSnapshot;

        let mut dns = finding("Broken <DNS>", "dns");
        dns.id = "dns_id".to_string();
        let mut still = finding("Still open", "open");
        still.id = "still_id".to_string();
        let mut new_issue = finding("New issue", "new");
        new_issue.id = "new_id".to_string();

        let prev = ScanSnapshot::from_issues_at(&[dns, still.clone()], 60, "2026-12-12 08:00:00");
        let curr = ScanSnapshot::from_issues_at(
            &[still.clone(), new_issue.clone()],
            80,
            "2026-12-12 09:00:00",
        );
        let diff = prev.diff_against(&curr);

        // JSON includes `scan_diff` only when provided.
        let json_none: serde_json::Value = serde_json::from_str(
            &DiagnosticReporter::to_json_with_diff(&[still.clone()], 80, &[], &[], None),
        )
        .unwrap();
        assert!(json_none.get("scan_diff").is_none());

        let json_some: serde_json::Value = serde_json::from_str(
            &DiagnosticReporter::to_json_with_diff(&[still.clone()], 80, &[], &[], Some(&diff)),
        )
        .unwrap();
        assert_eq!(json_some["scan_diff"]["resolved"][0]["id"], "dns_id");
        assert_eq!(json_some["scan_diff"]["new"][0]["id"], "new_id");

        // Markdown escapes diff titles and includes section.
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[still.clone(), new_issue.clone()],
            80,
            &[],
            0,
            &[],
            Some(&diff),
        );
        assert!(md.contains("## Changes Since Last Scan"), "{md}");
        assert!(md.contains(r"Broken \<DNS\>"), "{md}");
        assert!(md.contains("New issue"), "{md}");
        assert!(
            !DiagnosticReporter::to_markdown_with_diff(&[still.clone()], 80, &[], 0, &[], None)
                .contains("## Changes Since Last Scan")
        );

        // HTML escapes diff titles and renders health delta badge.
        let html = DiagnosticReporter::to_html_with_diff(
            &[still, new_issue],
            80,
            &[],
            0,
            &[],
            Some(&diff),
        );
        assert!(html.contains("Changes Since Last Scan"), "{html}");
        assert!(html.contains("+20 health"), "{html}");
        assert!(html.contains("Broken &lt;DNS&gt;"), "{html}");
        assert!(
            !DiagnosticReporter::to_html_with_diff(&[], 100, &[], 0, &[], None)
                .contains("Changes Since Last Scan")
        );
    }

    /// Regression test for Bug #40: inline code spans in Markdown diff reports
    /// must not backslash-escape underscores and must pick a safe backtick
    /// fence when an ID contains backticks.
    #[test]
    fn md_inline_code_and_diff_issue_ids_follow_commonmark_rules() {
        use crate::engine::scan_diff::ScanSnapshot;

        assert_eq!(md_inline_code("sys_sfc_corrupt"), "`sys_sfc_corrupt`");
        assert_eq!(md_inline_code("net_dns_failure"), "`net_dns_failure`");
        assert_eq!(md_inline_code("a`b"), "``a`b``");
        assert_eq!(md_inline_code("`lead`"), "`` `lead` ``");
        assert_eq!(md_inline_code("``double``"), "``` ``double`` ```");
        assert_eq!(md_inline_code(" padded "), "`  padded  `");
        assert_eq!(md_inline_code("line1\nline2"), "`line1 line2`");

        let mut resolved = finding("Corrupt system files", "sfc");
        resolved.id = "sys_sfc_corrupt".to_string();
        let mut added = finding("Broken DNS", "dns");
        added.id = "net_dns_failure".to_string();
        let mut ticky = finding("Backtick ID", "tick");
        ticky.id = "`weird_id`".to_string();

        let prev = ScanSnapshot::from_issues_at(&[resolved], 70, "2026-12-12 08:00:00");
        let curr = ScanSnapshot::from_issues_at(
            &[added.clone(), ticky.clone()],
            60,
            "2026-12-12 09:00:00",
        );
        let diff = prev.diff_against(&curr);

        let md = DiagnosticReporter::to_markdown_with_diff(
            &[added, ticky],
            60,
            &[],
            0,
            &[],
            Some(&diff),
        );
        assert!(md.contains("(`sys_sfc_corrupt`)"), "{md}");
        assert!(md.contains("(`net_dns_failure`)"), "{md}");
        assert!(md.contains("(`` `weird_id` ``)"), "{md}");
        assert!(!md.contains(r"sys\_sfc\_corrupt"), "{md}");
        assert!(!md.contains(r"net\_dns\_failure"), "{md}");
    }

    #[test]
    fn save_report_redacts_and_escapes_hostname_override_across_all_formats() {
        let dir = crate::utils::test_tmp::TempDir::new("reporter_hostname_redact");
        let issues = sample_issues();
        let host = report_hostname();
        let input = ReportInput {
            issues: &issues,
            health_score: 80,
            audit_entries: &[],
            archived: 0,
            not_checked: &[],
            scan_diff: None,
            hostname: Some(REDACTED_HOSTNAME),
        };

        let json_path = dir.join("report.json");
        DiagnosticReporter::save_report(&json_path, &input).unwrap();
        let json_raw = std::fs::read_to_string(&json_path).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&json_raw).unwrap();
        assert_eq!(doc["hostname"], REDACTED_HOSTNAME);
        if !host.is_empty() && !host.eq_ignore_ascii_case("Windows PC") {
            assert!(!json_raw.contains(&host), "host leaked in JSON");
        }

        let md_path = dir.join("report.md");
        DiagnosticReporter::save_report(&md_path, &input).unwrap();
        let md_raw = std::fs::read_to_string(&md_path).unwrap();
        let (outside, _) = outside_and_blocks(&md_raw);
        for line in outside.lines() {
            assert_eq!(
                unescaped_count(line, '<'),
                0,
                "unescaped `<` in Markdown: {line}"
            );
        }
        assert!(outside.contains(r"\<computer\>"));
        if !host.is_empty() && !host.eq_ignore_ascii_case("Windows PC") {
            assert!(!md_raw.contains(&host), "host leaked in Markdown");
        }

        let html_path = dir.join("report.html");
        DiagnosticReporter::save_report(&html_path, &input).unwrap();
        let html_raw = std::fs::read_to_string(&html_path).unwrap();
        assert!(!html_raw.contains("<computer>"), "unescaped HTML tag");
        assert!(html_raw.contains("&lt;computer&gt;"));
        if !host.is_empty() && !host.eq_ignore_ascii_case("Windows PC") {
            assert!(!html_raw.contains(&host), "host leaked in HTML");
        }
    }
}
