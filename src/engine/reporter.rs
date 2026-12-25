use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::{ScanDiff, SnapshotIssue};
use crate::safety::audit::AuditEntry;
use colored::*;
use std::path::Path;

pub struct DiagnosticReporter;

// CommonMark/GFM punctuation escaped outside code blocks; `$` prevents GitHub math parsing.
const MD_SPECIAL: &[char] = &[
    '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|', '<', '>', '&',
    '~', '=', '$',
];

pub const REDACTED_HOSTNAME: &str = "<computer>";

pub struct ReportInput<'a> {
    pub issues: &'a [Issue],
    pub health_score: u8,
    pub audit_entries: &'a [AuditEntry],
    pub archived: usize,
    pub not_checked: &'a [String],
    pub scan_diff: Option<&'a ScanDiff>,
    pub hostname: Option<&'a str>,
}

pub(super) struct ReportSummary<'a> {
    pub(super) input: &'a ReportInput<'a>,
    pub(super) hostname: String,
    pub(super) timestamp: String,
    pub(super) crit: usize,
    pub(super) warn: usize,
    pub(super) info: usize,
    pub(super) fixed: usize,
    pub(super) restart: usize,
    pub(super) open: usize,
    pub(super) archived_note: Option<String>,
}

impl<'a> ReportSummary<'a> {
    fn from_input(input: &'a ReportInput<'a>) -> Self {
        let (crit, warn, info) = Severity::counts(input.issues);
        let (fixed, restart, open) = status_counts(input.issues);
        Self {
            input,
            hostname: effective_hostname(input.hostname),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            crit,
            warn,
            info,
            fixed,
            restart,
            open,
            archived_note: archived_note(input.archived),
        }
    }
}

fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

fn flatten_line_breaks(value: &str) -> String {
    value
        .split(is_line_break)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn max_backtick_run(content: &str) -> usize {
    let (mut longest, mut run) = (0, 0);
    for c in content.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    longest
}

fn report_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows PC".to_string())
}

fn effective_hostname(override_host: Option<&str>) -> String {
    override_host.map_or_else(report_hostname, str::to_string)
}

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

pub(super) fn archived_note(archived: usize) -> Option<String> {
    match archived {
        0 => None,
        1 => Some("1 archived finding is not included.".to_string()),
        n => Some(format!("{n} archived findings are not included.")),
    }
}

// Fence is one backtick longer than any run in `content` (minimum 3) so nothing closes it early.
fn md_code_block(content: &str) -> String {
    let fence = "`".repeat((max_backtick_run(content) + 1).max(3));
    format!("{fence}\n{content}\n{fence}")
}

// Backslashes are literal inside code spans, so choose a longer fence and pad per CommonMark §6.1.
fn md_inline_code(content: &str) -> String {
    let flat = flatten_line_breaks(content);
    let fence = "`".repeat(max_backtick_run(&flat) + 1);
    let edge_tick = flat.starts_with('`') || flat.ends_with('`');
    let all_spaces = !flat.is_empty() && flat.bytes().all(|b| b == b' ');
    let pad = edge_tick || (flat.starts_with(' ') && flat.ends_with(' ') && !all_spaces);
    if pad {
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

    pub fn print_cli_report(
        issues: &[Issue],
        health_score: u8,
        archived: usize,
        not_checked: &[String],
    ) {
        println!("\n{}", "═══ WINMEDIC DIAGNOSTIC REPORT ═══".cyan().bold());
        let score = if health_score >= 80 {
            health_score.to_string().green().bold()
        } else if health_score >= 50 {
            health_score.to_string().yellow().bold()
        } else {
            health_score.to_string().red().bold()
        };
        println!("Overall health score: {score}/100");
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
            let sev = match issue.severity {
                Severity::Critical => "[CRITICAL]".red().bold(),
                Severity::Warning => "[WARNING]".yellow().bold(),
                Severity::Info => "[INFO]".cyan(),
            };
            let status = match Status::of(issue) {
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
                sev,
                status,
                issue.category.magenta().bold(),
                issue.title.bold()
            );
            println!("   └─ {}", issue.description);
            println!("      Recommended fix: {}", issue.recommended_fix.green());
            println!();
        }
    }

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

    pub fn render_markdown(input: &ReportInput<'_>) -> String {
        let s = ReportSummary::from_input(input);
        let waiting = if s.restart > 0 {
            format!(", {} waiting for a restart", s.restart)
        } else {
            String::new()
        };
        let mut md = format!(
            "# WinMedic Diagnostic & System Report\n\n\
            - **System:** {}\n- **Generated:** {}\n- **Health score:** {}/100\n\
            - **Issues found:** {} (critical: {}, warnings: {}, informational: {})\n\
            - **Status:** {} fixed{}, {} open\n\n",
            escape_md(&s.hostname),
            s.timestamp,
            input.health_score,
            input.issues.len(),
            s.crit,
            s.warn,
            s.info,
            s.fixed,
            waiting,
            s.open
        );
        if let Some(note) = &s.archived_note {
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
                let status = format!("[{}]", Status::of(issue).label());
                md.push_str(&format!(
                    "### {}. {} [{}] {}\n\n- **Category:** {}\n- **Module:** {}\n\
                    - **Risk level:** {}\n- **Status:** {}\n- **Description:** {}\n\n\
                    **Technical details:**\n{}\n\n**Recommended fix:** {}\n\n",
                    idx + 1,
                    issue.severity.badge(),
                    status,
                    escape_md(&issue.title),
                    escape_md(&issue.category),
                    escape_md(&issue.module_id),
                    issue.risk_score.badge(),
                    status,
                    escape_md(&issue.description),
                    md_code_block(&issue.technical_details),
                    escape_md(&issue.recommended_fix)
                ));
                if let Some(err) = &issue.fix_error {
                    md.push_str(&format!("> **Repair error:** {}\n\n", escape_md(err)));
                }
                if !issue.fix_steps.is_empty() {
                    md.push_str("**Planned steps:**\n");
                    for (i, step) in issue.fix_steps.iter().enumerate() {
                        md.push_str(&format!("{}. {}\n", i + 1, escape_md(step)));
                    }
                    md.push('\n');
                }
            }
        }
        if !input.audit_entries.is_empty() {
            md.push_str("---\n\n## Audit & Repair Log\n\n");
            md.push_str("| Time | Action | Module | Title | Status | Details |\n");
            md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
            for e in input.audit_entries {
                md.push_str(&format!(
                    "| {} | {} | {} | {} | {} | {} |\n",
                    escape_md(&e.timestamp),
                    escape_md(&e.action_type),
                    escape_md(&e.module_id),
                    escape_md(&e.title),
                    escape_md(&e.status),
                    escape_md(&e.details)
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

    pub fn render_html(input: &ReportInput<'_>) -> String {
        super::reporter_html::render(&ReportSummary::from_input(input))
    }

    // Keep everything from the first match onward so autumn DST fallback entries are not dropped.
    pub fn audit_since(entries: &[AuditEntry], since: &str) -> Vec<AuditEntry> {
        entries
            .iter()
            .position(|e| crate::safety::audit::timestamp_ge(&e.timestamp, since))
            .map_or_else(Vec::new, |first| entries[first..].to_vec())
    }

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

    // Writes atomically beside `path` so a failed save never truncates the previous report.
    pub fn save_report(path: &Path, input: &ReportInput<'_>) -> std::io::Result<()> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("html")
            .to_lowercase();
        let content = match ext.as_str() {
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
    use crate::engine::scan_diff::ScanSnapshot;

    fn mk(id: &str, t: &str, d: &str) -> Issue {
        let mut i = Issue::new(
            id,
            "m",
            t,
            "C",
            Severity::Warning,
            RiskScore::Low,
            "d",
            d,
            "f",
            vec![],
        );
        i.fix_steps.push("step".into());
        i
    }

    fn au(ts: &str, title: &str, status: &str, details: &str) -> AuditEntry {
        let (ts, action_type, module_id) = (ts.into(), "FIX".into(), "m".into());
        let (title, status, details, duration_ms) =
            (title.into(), status.into(), details.into(), None);
        AuditEntry {
            timestamp: ts,
            action_type,
            module_id,
            title,
            status,
            details,
            duration_ms,
        }
    }

    fn check(hay: &str, all: &str, none: &str) {
        for s in all.split('|').filter(|s| !s.is_empty()) {
            assert!(hay.contains(s), "missing {s:?}");
        }
        for s in none.split('|').filter(|s| !s.is_empty()) {
            assert!(!hay.contains(s), "unexpected {s:?}");
        }
    }

    fn split_fences(md: &str) -> (String, Vec<(usize, String)>) {
        let (mut out, mut blocks, mut open) =
            (String::new(), Vec::new(), None::<(usize, Vec<&str>)>);
        for l in md.lines() {
            let ticks = !l.is_empty() && l.bytes().all(|b| b == b'`');
            match open.take() {
                Some((n, body)) if ticks && l.len() >= n => blocks.push((n, body.join("\n"))),
                Some((n, mut body)) => {
                    body.push(l);
                    open = Some((n, body));
                }
                None if ticks && l.len() >= 3 => open = Some((l.len(), Vec::new())),
                None => out.push_str(&format!("{l}\n")),
            }
        }
        assert!(open.is_none());
        (out, blocks)
    }

    fn unesc(line: &str, ch: char) -> usize {
        let (mut n, mut it) = (0, line.chars());
        while let Some(c) = it.next() {
            if c == '\\' {
                it.next();
            } else if c == ch {
                n += 1;
            }
        }
        n
    }

    #[test]
    fn markdown_escaping_and_commonmark_fences() {
        let raw = r"a|b<c>&d*e_f`g[h](i)#j+k-l.m!n~o\p=q$r";
        let esc = r"a\|b\<c\>\&d\*e\_f\`g\[h\]\(i\)\#j\+k\-l\.m\!n\~o\\p\=q\$r";
        assert_eq!(escape_md(raw), esc);
        assert_eq!(escape_md("a\r\nb\n\n\u{2028}c"), "a b c");
        assert_eq!(md_code_block("a ``` b"), "````\na ``` b\n````");
        let cases = [
            ("sys_sfc_corrupt", "`sys_sfc_corrupt`"),
            ("a`b", "``a`b``"),
            ("`l`", "`` `l` ``"),
            ("``d``", "``` ``d`` ```"),
            (" p ", "`  p  `"),
            ("1\n2", "`1 2`"),
        ];
        for (i, e) in cases {
            assert_eq!(md_inline_code(i), e);
        }
        let det = "pre\n```\nmid\n````\npost";
        let tag = "<img src=x onerror=alert(1)>";
        let mut br = mk("sys_sfc_corrupt", &format!("Cache | stale {tag}"), det);
        br.description = "first\n# not a heading\n| not a cell |".into();
        let mut ticky = mk("`weird_id`", "Backtick", "d");
        ticky.severity = Severity::Critical;
        let p = ScanSnapshot::from_issues_at(&[br.clone()], 70, "t0");
        let c = ScanSnapshot::from_issues_at(&[ticky.clone()], 60, "t1");
        let a = [au("t", &format!("Repair | {tag}"), "FAILED", "2 | c\r\nx")];
        let md = DiagnosticReporter::to_markdown_with_diff(
            &[br, ticky],
            60,
            &a,
            0,
            &[],
            Some(&p.diff_against(&c)),
        );
        let (out, blocks) = split_fences(&md);
        assert_eq!(blocks[0], (5, det.into()));
        assert!(
            out.lines()
                .filter(|l| l.starts_with('|'))
                .all(|r| unesc(r, '|') == 7)
        );
        assert!(
            out.lines()
                .all(|l| unesc(l, '<') == 0 && !l.starts_with("# not"))
        );
        check(
            &md,
            "(`sys_sfc_corrupt`)|(`` `weird_id` ``)",
            r"sys\_sfc\_corrupt",
        );
    }

    #[test]
    fn reports_render_statuses_counts_unchecked_archived_and_diff() {
        let mut r = mk("sys_sfc_corrupt", "Broken <DNS>", "d");
        (r.requires_reboot, r.is_reboot_pending) = (true, true);
        let mut ntr = mk("storage_temp", "Temp", "d");
        ntr.record_repair(&Ok(crate::modules::Repaired::NothingToRemove(
            "kept".into(),
        )));
        let mut fx = mk("fixed_id", "Fixed", "d");
        fx.is_fixed = true;
        let p = ScanSnapshot::from_issues_at(
            &[mk("dns_id", "Broken <DNS>", "d"), fx.clone()],
            60,
            "t0",
        );
        let c = ScanSnapshot::from_issues_at(&[r.clone()], 80, "t1");
        let diff = p.diff_against(&c);
        let notes = ["The <store> was not checked | timeout.".to_string()];
        let a = [
            au("t", "S", "CANCELLED", "stop"),
            au("t", "S", "PARTIAL", "1"),
        ];
        let list = [r, ntr, fx];
        let md = DiagnosticReporter::to_markdown_with_diff(&list, 80, &a, 2, &notes, Some(&diff));
        let html = DiagnosticReporter::to_html_with_diff(&list, 80, &a, 1, &notes, Some(&diff));
        let j = DiagnosticReporter::to_json_with_diff(&[], 100, &[], &notes, Some(&diff));
        let json: serde_json::Value = serde_json::from_str(&j).unwrap();
        check(
            &md,
            "[[RESTART]]|[[NOTHING TO REMOVE]]|2 archived findings|## Changes Since Last Scan",
            "<store>",
        );
        let hdr = &html[html.find("<header>").unwrap()..html.find("</header>").unwrap()];
        check(hdr, "<svg|viewBox=\"0 0 256 256\"", "");
        check(
            &html,
            "status-pill status-restart|NOTHING TO REMOVE|status-fixed|Fixed / restart / open|>1 archived finding is not included.<|&lt;store&gt;|badge-warn\">CANCELLED</span>|badge-warn\">PARTIAL</span>|+20 health",
            "",
        );
        assert_eq!(json["not_checked"][0], notes[0]);
        assert_eq!(
            (
                json["scan_diff"]["resolved"][0]["id"].as_str(),
                json["scan_diff"]["new"][0]["id"].as_str()
            ),
            (Some("dns_id"), Some("sys_sfc_corrupt"))
        );
        let one = [mk("a", "A", "d")];
        let cm = DiagnosticReporter::to_markdown_with_diff(&one, 90, &[], 0, &[], None);
        let ch = DiagnosticReporter::to_html_with_diff(&one, 90, &[], 0, &[], None);
        let cj: serde_json::Value = serde_json::from_str(&DiagnosticReporter::to_json_with_diff(
            &[],
            100,
            &[],
            &[],
            None,
        ))
        .unwrap();
        check(
            &cm,
            "0 fixed, 1 open",
            "archived finding|not checked|Changes Since Last Scan",
        );
        check(
            &ch,
            "Fixed / open",
            "archived finding|not checked|status-pill status-restart",
        );
        assert!(cj.get("scan_diff").is_none());
    }

    #[test]
    fn audit_since_and_save_report_atomic_redaction() {
        let hist = [
            au("2026-10-25 02:50:00", "a", "OK", ""),
            au("2026-10-25 02:58:00", "b", "OK", ""),
            au("2026-10-25 02:05:00", "c", "OK", ""),
        ];
        let run = DiagnosticReporter::audit_since(&hist, "2026-10-25 02:55:00");
        assert_eq!(
            (
                run.len(),
                run[0].timestamp.as_str(),
                run[1].timestamp.as_str()
            ),
            (2, "2026-10-25 02:58:00", "2026-10-25 02:05:00")
        );
        let dir = crate::utils::test_tmp::TempDir::new("reporter_save");
        let (taken, issues, host) = (
            dir.write_file("taken", b"x"),
            [mk("i", "T", "d")],
            report_hostname(),
        );
        let (audit_entries, not_checked, hostname) = (&[][..], &[][..], Some(REDACTED_HOSTNAME));
        let inp = ReportInput {
            issues: &issues,
            health_score: 55,
            audit_entries,
            archived: 0,
            not_checked,
            scan_diff: None,
            hostname,
        };
        assert!(DiagnosticReporter::save_report(&taken.join("r.html"), &inp).is_err());
        let (jp, mp, hp) = (dir.join("r.json"), dir.join("r.md"), dir.join("r.html"));
        DiagnosticReporter::save_report_with_diff(&jp, &issues, 80, &[], 0, &[], None).unwrap();
        for p in [&jp, &mp, &hp] {
            DiagnosticReporter::save_report(p, &inp).unwrap();
        }
        assert_eq!(dir.names(), ["r.html", "r.json", "r.md", "taken"]);
        let jr = std::fs::read_to_string(jp).unwrap();
        let mr = std::fs::read_to_string(mp).unwrap();
        let hr = std::fs::read_to_string(hp).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&jr).unwrap();
        assert_eq!(
            (doc["hostname"].as_str(), doc["health_score"].as_u64()),
            (Some(REDACTED_HOSTNAME), Some(55))
        );
        assert!(split_fences(&mr).0.contains(r"\<computer\>"));
        check(&hr, "&lt;computer&gt;", "<computer>");
        if !host.is_empty() && !host.eq_ignore_ascii_case("Windows PC") {
            for b in [&jr, &mr, &hr] {
                check(b, "", &host);
            }
        }
    }
}
