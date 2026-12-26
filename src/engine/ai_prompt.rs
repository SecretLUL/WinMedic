//! Privacy-redacted AI prompt wrapper around the regular Markdown diagnostic report.

use crate::engine::issue::{Issue, Severity};
use crate::engine::scan_diff::{ScanDiff, SnapshotIssue};
use crate::utils::crash_report::Identity;
use std::fmt::Write as _;

const MAX_DIFF_ITEMS: usize = 6;
const MAX_DESCRIPTION_CHARS: usize = 320;
const DIAGNOSTIC_DETAIL_MAX_LINES: usize = 18;
const DIAGNOSTIC_DETAIL_MAX_CHARS: usize = 1400;
const ROUTINE_DETAIL_MAX_LINES: usize = 6;
const ROUTINE_DETAIL_MAX_CHARS: usize = 420;
const MAX_STEPS_PER_FINDING: usize = 4;

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let cut: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{cut}...")
}

fn truncate_multiline(text: &str, max_lines: usize, max_chars: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept = lines
        .iter()
        .take(max_lines)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let omitted = lines.len().saturating_sub(max_lines);
    if kept.chars().count() > max_chars {
        kept = truncate_chars(&kept, max_chars);
    } else if omitted > 0 {
        let _ = write!(kept, "\n... ({omitted} more line(s) omitted)");
    }
    kept
}

fn is_diagnostic_finding(issue: &Issue) -> bool {
    issue.advice_only
        || issue.fix_error.is_some()
        || issue.severity == Severity::Critical
        || matches!(issue.module_id.as_str(), "bsod" | "whea" | "storage")
}

fn push_diff_list(out: &mut String, label: &str, items: &[SnapshotIssue]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "- {label} ({}):", items.len());
    for item in items.iter().take(MAX_DIFF_ITEMS) {
        let _ = writeln!(
            out,
            "  - {} (`{}`)",
            collapse_whitespace(&item.title),
            item.id
        );
    }
    let extra = items.len().saturating_sub(MAX_DIFF_ITEMS);
    if extra > 0 {
        let _ = writeln!(out, "  - ... ({extra} more)");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPromptContext {
    pub winmedic_version: String,
    pub windows_build: String,
    pub architecture: String,
    pub identity: Identity,
}

impl AiPromptContext {
    pub fn for_this_pc() -> Self {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "x64 (x86_64)",
            "aarch64" => "ARM64 (aarch64)",
            "x86" => "x86",
            other => other,
        };
        Self {
            winmedic_version: env!("CARGO_PKG_VERSION").to_string(),
            windows_build: crate::utils::crash_log::windows_build(),
            architecture: architecture.to_string(),
            identity: Identity::of_this_pc(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AiPromptInput<'a> {
    pub issues: &'a [Issue],
    pub health_score: u8,
    pub scan_diff: Option<&'a ScanDiff>,
    pub not_checked: &'a [String],
    pub archived_count: usize,
}

// Scrub before Markdown rendering so backslash-escaping in `escape_md` cannot hide identity tokens.
fn scrub_issue(issue: &Issue, id: &Identity) -> Issue {
    let mut c = issue.clone();
    c.id = id.scrub_for_sharing(&c.id);
    c.module_id = id.scrub_for_sharing(&c.module_id);
    c.title = id.scrub_for_sharing(&c.title);
    c.category = id.scrub_for_sharing(&c.category);
    c.description = id.scrub_for_sharing(&c.description);
    c.technical_details = id.scrub_for_sharing(&c.technical_details);
    c.recommended_fix = id.scrub_for_sharing(&c.recommended_fix);
    c.fix_steps = c
        .fix_steps
        .iter()
        .map(|s| id.scrub_for_sharing(s))
        .collect();
    c.fix_error = c.fix_error.as_deref().map(|s| id.scrub_for_sharing(s));
    c.nothing_to_remove = c
        .nothing_to_remove
        .as_deref()
        .map(|s| id.scrub_for_sharing(s));
    c
}

fn scrub_snap(item: &SnapshotIssue, id: &Identity) -> SnapshotIssue {
    let mut c = item.clone();
    c.id = id.scrub_for_sharing(&c.id);
    c.module_id = id.scrub_for_sharing(&c.module_id);
    c.title = id.scrub_for_sharing(&c.title);
    c
}

fn scrub_diff(diff: &ScanDiff, id: &Identity) -> ScanDiff {
    ScanDiff {
        previous_timestamp: id.scrub_for_sharing(&diff.previous_timestamp),
        previous_health_score: diff.previous_health_score,
        current_timestamp: id.scrub_for_sharing(&diff.current_timestamp),
        current_health_score: diff.current_health_score,
        resolved: diff.resolved.iter().map(|i| scrub_snap(i, id)).collect(),
        persisting: diff.persisting.iter().map(|i| scrub_snap(i, id)).collect(),
        new: diff.new.iter().map(|i| scrub_snap(i, id)).collect(),
    }
}

pub fn build_ai_prompt(input: &AiPromptInput<'_>, ctx: &AiPromptContext) -> String {
    let id = &ctx.identity;
    let issues: Vec<Issue> = input.issues.iter().map(|i| scrub_issue(i, id)).collect();
    let not_checked: Vec<String> = input
        .not_checked
        .iter()
        .map(|s| id.scrub_for_sharing(s))
        .collect();
    let diff = input.scan_diff.map(|d| scrub_diff(d, id));

    let mut open: Vec<&Issue> = Vec::new();
    let mut fixed_count = 0usize;
    let mut restart_pending_count = 0usize;
    for issue in &issues {
        if issue.is_fixed || issue.nothing_to_remove.is_some() {
            fixed_count += 1;
        } else if issue.is_reboot_pending {
            restart_pending_count += 1;
        } else {
            open.push(issue);
        }
    }
    let (crit_count, warn_count, info_count) = Severity::counts(open.iter().copied());
    let advice_count = open.iter().filter(|i| i.advice_only).count();
    let mut summary_parts = vec![format!(
        "{} open ({crit_count} critical, {warn_count} warning, {info_count} info; {advice_count} advice-only/manual)",
        open.len()
    )];
    if fixed_count > 0 {
        summary_parts.push(format!("{fixed_count} fixed"));
    }
    if restart_pending_count > 0 {
        summary_parts.push(format!("{restart_pending_count} waiting for restart"));
    }
    if input.archived_count > 0 {
        summary_parts.push(format!("{} archived (omitted)", input.archived_count));
    }

    let mut out = format!(
        "Help me diagnose and fix this Windows PC based on the WinMedic report below.\n\
         Focus on root causes, prioritize open manual/failed findings, and give concise steps.\n\n\
         ## System Context\n\
         - WinMedic: v{}\n\
         - Windows: {} ({})\n\
         - Health score: {}/100\n\
         - Findings: {}\n",
        ctx.winmedic_version,
        collapse_whitespace(&ctx.windows_build),
        collapse_whitespace(&ctx.architecture),
        input.health_score,
        summary_parts.join(", "),
    );

    if !open.is_empty() {
        open.sort_by_key(|i| {
            let rank = if i.fix_error.is_some() {
                0
            } else if i.advice_only {
                1
            } else {
                2
            };
            (i.severity, rank)
        });
        out.push_str("\n## Priority Summary\n");
        for i in &open {
            let kind = if i.fix_error.is_some() {
                "REPAIR FAILED"
            } else if i.advice_only {
                "ADVICE/MANUAL"
            } else {
                "AUTO-FIXABLE"
            };
            let title = collapse_whitespace(&i.title);
            let _ = writeln!(
                out,
                "- [{}] [{kind}] {title} (`{}`)",
                i.severity.name(),
                i.id
            );
        }

        out.push_str("\n## Open Findings\n");
        for i in &open {
            let _ = writeln!(
                out,
                "\n### [{}] {} (`{}`)",
                i.severity.name(),
                collapse_whitespace(&i.title),
                i.id
            );
            let desc = truncate_chars(&collapse_whitespace(&i.description), MAX_DESCRIPTION_CHARS);
            if !desc.is_empty() {
                let _ = writeln!(out, "{desc}");
            }
            if let Some(err) = i.fix_error.as_deref().filter(|s| !s.trim().is_empty()) {
                let _ = writeln!(out, "- Repair error: {}", collapse_whitespace(err));
            }
            if !i.technical_details.trim().is_empty() {
                let (max_lines, max_chars) = if is_diagnostic_finding(i) {
                    (DIAGNOSTIC_DETAIL_MAX_LINES, DIAGNOSTIC_DETAIL_MAX_CHARS)
                } else {
                    (ROUTINE_DETAIL_MAX_LINES, ROUTINE_DETAIL_MAX_CHARS)
                };
                let details = truncate_multiline(i.technical_details.trim(), max_lines, max_chars);
                let _ = writeln!(out, "```text\n{details}\n```");
            }
            if !i.fix_steps.is_empty() {
                for step in i.fix_steps.iter().take(MAX_STEPS_PER_FINDING) {
                    let _ = writeln!(out, "- {}", collapse_whitespace(step));
                }
                let extra = i.fix_steps.len().saturating_sub(MAX_STEPS_PER_FINDING);
                if extra > 0 {
                    let _ = writeln!(out, "- ... ({extra} more step(s) omitted)");
                }
            }
        }
    }

    if let Some(ref d) = diff {
        out.push_str("\n## Changes Since Last Scan\n");
        let _ = writeln!(out, "- {}", d.summary_line());
        push_diff_list(&mut out, "Resolved", &d.resolved);
        push_diff_list(&mut out, "Persisting", &d.persisting);
        push_diff_list(&mut out, "New", &d.new);
    }

    if !not_checked.is_empty() {
        out.push_str("\n## Not Checked\n");
        for note in &not_checked {
            let _ = writeln!(out, "- {}", collapse_whitespace(note));
        }
    }

    out.push_str(
        "\n## WinMedic CLI (for coding agents)\n\
         - Inspect full finding: `winmedic --show <id> --json --redact`\n\
         - Preview repair: `winmedic --dry-run --fix <id> --json`\n\
         - Repair & verify: `winmedic --fix <id> --verify --json` (pass `--allow-high-risk` only after explicit user confirmation)\n\
         - Backups & undo: `winmedic --backups --json` | `winmedic --rollback <id>`\n\
         - If this shell is not elevated, present the exact `winmedic` commands for the user to run as Administrator.\n",
    );
    id.scrub_for_sharing(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::{RiskScore, Severity};
    use crate::engine::scan_diff::ScanSnapshot;

    fn run(i: &[Issue], d: Option<&ScanDiff>, n: &[String], u: &str, c: &str, dom: &str) -> String {
        let (profile, user, computer, domain) =
            (format!(r"C:\Users\{u}"), u.into(), c.into(), dom.into());
        let id = Identity {
            profile,
            user,
            computer,
            domain,
        };
        let ctx = AiPromptContext {
            winmedic_version: "1.1.0".into(),
            windows_build: "W11".into(),
            architecture: "x64".into(),
            identity: id,
        };
        let inp = AiPromptInput {
            issues: i,
            health_score: 60,
            scan_diff: d,
            not_checked: n,
            archived_count: 1,
        };
        build_ai_prompt(&inp, &ctx)
    }

    fn mk(id: &str, t: &str, s: Severity, d: &str) -> Issue {
        Issue::new(id, "m", t, "C", s, RiskScore::Low, "d", d, "f", vec![])
    }

    #[test]
    fn prompt_header_priority_markdown_diff_and_cli_hints() {
        let prev =
            ScanSnapshot::from_issues_at(&[mk("dns", "DNS", Severity::Warning, "")], 70, "t0");
        let tdr = mk("tdr", "GPU", Severity::Warning, "E4101").with_advice_only();
        let crit = mk("dsk", "Disk", Severity::Critical, "SMART");
        let curr = ScanSnapshot::from_issues_at(&[tdr.clone(), crit.clone()], 85, "t1");
        let p = run(
            &[tdr, crit],
            Some(&prev.diff_against(&curr)),
            &["BL".into()],
            "A",
            "H",
            "",
        );
        assert!(p.find("dsk").unwrap() < p.find("tdr").unwrap());
        let want = "W11 (x64)|## System Context|## Priority Summary|[WARNING] [ADVICE/MANUAL] GPU (`tdr`)|## Open Findings|## Changes Since Last Scan|E4101|BL|--show <id> --json --redact|--dry-run --fix <id> --json|--fix <id> --verify --json|--allow-high-risk|--backups --json|--rollback <id>";
        for s in want.split('|') {
            assert!(p.contains(s), "{s}");
        }
    }

    #[test]
    fn prompt_caps_details_steps_and_excludes_fixed_findings() {
        let mut fixed = mk("fx_id", "FixedItem", Severity::Info, "FIXED_SECRET");
        fixed.is_fixed = true;
        let long_desc = "D".repeat(MAX_DESCRIPTION_CHARS + 120);
        let long_det = (0..30)
            .map(|n| format!("line-{n:02}"))
            .collect::<Vec<_>>()
            .join("\n");
        let steps = (0..8).map(|n| format!("step-{n}")).collect::<Vec<_>>();
        let open = Issue::new(
            "op_id",
            "cleaner",
            "OpenItem",
            "C",
            Severity::Warning,
            RiskScore::Low,
            long_desc,
            long_det,
            "f",
            steps,
        );
        let p = run(&[fixed, open], None, &[], "A", "H", "");
        assert!(!p.contains("FIXED_SECRET") && !p.contains("fx_id"));
        assert_eq!(p.matches("### [WARNING] OpenItem (`op_id`)").count(), 1);
        assert!(!p.contains("line-20") && !p.contains("step-7"));
        assert!(p.contains("line-00") && p.contains("step-0") && p.contains("..."));
    }

    #[test]
    fn prompt_redacts_identity_and_unicode_before_escaping() {
        let det = "C:\\Users\\JaneDoe.bak\nC:\\Users\\AliceDev\\a\nC:\\Users\\Public\\d\nC:\\Users\\Default\\n\nCORPNET\\AliceDev S-1-5-21-1234567890-2345678901-3456789012-1001";
        let f = mk("t", "AliceDev on WORKSTATION-99", Severity::Critical, det).with_advice_only();
        let p = run(
            &[f],
            None,
            &["WORKSTATION-99".into()],
            "AliceDev",
            "WORKSTATION-99",
            "CORPNET",
        );
        for b in "alicedev|janedoe|workstation-99|corpnet|s-1-5-21-1234567890".split('|') {
            assert!(!p.to_lowercase().contains(b), "{b}");
        }
        for o in "%USERPROFILE%|<computer>|<user>.bak|C:\\Users\\Public\\d|C:\\Users\\Default\\n"
            .split('|')
        {
            assert!(p.contains(o), "{o}");
        }
        let u = mk(
            "t",
            "T",
            Severity::Warning,
            "C:\\USERS\\\u{130}BRAHIM\\Desktop on pc-ankara",
        );
        let up = run(&[u], None, &[], "\u{130}brahim", "PC-ANKARA", "");
        assert!(
            !up.contains("BRAHIM")
                && !up.to_lowercase().contains("pc-ankara")
                && up.contains(r"%USERPROFILE%\Desktop")
        );
    }
}
