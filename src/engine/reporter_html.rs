//! Self-contained HTML diagnostic report renderer.

use crate::engine::issue::{Issue, Severity};
use crate::engine::reporter::{Status, archived_note, status_counts};
use crate::engine::scan_diff::ScanDiff;
use crate::safety::audit::AuditEntry;

/// The app icon's source, drawn in the HTML report's header.
const LOGO_SVG: &str = include_str!("../../assets/logo.svg");

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn render(
    issues: &[Issue],
    health_score: u8,
    audit_entries: &[AuditEntry],
    archived: usize,
    not_checked: &[String],
    scan_diff: Option<&ScanDiff>,
) -> String {
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows PC".to_string());

    let crit_count = issues
        .iter()
        .filter(|i| i.severity == Severity::Critical)
        .count();
    let warn_count = issues
        .iter()
        .filter(|i| i.severity == Severity::Warning)
        .count();
    let (fixed_count, restart_count, open_count) = status_counts(issues);
    // A third number only when a repair waits for the restart, so a
    // report of a scan reads as it always did.
    let (counts_label, waiting) = if restart_count > 0 {
        (
            "Fixed / restart / open",
            format!("<span class=\"val-warn\">{restart_count}</span> / "),
        )
    } else {
        ("Fixed / open", String::new())
    };

    let health_color = if health_score >= 80 {
        "#10b981" // Emerald
    } else if health_score >= 50 {
        "#f59e0b" // Amber
    } else {
        "#ef4444" // Coral Red
    };

    let mut issues_html = String::new();
    if issues.is_empty() {
        issues_html.push_str(
            r#"
        <div class="empty-state">
            <div class="empty-icon">[OK]</div>
            <h3>No issues found</h3>
            <p>Your Windows system is in excellent, clean shape.</p>
        </div>
        "#,
        );
    } else {
        for (idx, issue) in issues.iter().enumerate() {
            let (sev_class, sev_label) = match issue.severity {
                Severity::Critical => ("badge-crit", "CRITICAL"),
                Severity::Warning => ("badge-warn", "WARNING"),
                Severity::Info => ("badge-info", "INFO"),
            };

            let status = Status::of(issue);
            let status_class = match status {
                Status::Fixed => "status-fixed",
                Status::Restart => "status-restart",
                Status::Failed => "status-failed",
                Status::NothingToRemove | Status::Advice | Status::Open => "status-open",
            };
            let status_label = status.label();

            let mut steps_html = String::new();
            if !issue.fix_steps.is_empty() {
                steps_html.push_str(if issue.advice_only {
                    "<div class=\"steps-title\">What to do:</div><ol class=\"steps-list\">"
                } else {
                    "<div class=\"steps-title\">Planned steps:</div><ol class=\"steps-list\">"
                });
                for step in &issue.fix_steps {
                    steps_html.push_str(&format!("<li>{}</li>", escape_html(step)));
                }
                steps_html.push_str("</ol>");
            }

            let fix_error_html = if let Some(ref err) = issue.fix_error {
                format!(
                    "<div class=\"error-banner\"><strong>Repair error:</strong> {}</div>",
                    escape_html(err)
                )
            } else {
                String::new()
            };

            issues_html.push_str(&format!(
                r#"
                <div class="card issue-card">
                    <div class="issue-header">
                        <div class="issue-title-group">
                            <span class="issue-number">#{idx}</span>
                            <span class="badge {sev_class}">{sev_label}</span>
                            <span class="badge badge-cat">{cat}</span>
                            <span class="issue-title">{title}</span>
                        </div>
                        <span class="status-pill {status_class}">{status_label}</span>
                    </div>
                    <div class="issue-body">
                        <p class="issue-desc">{desc}</p>
                        {fix_err}
                        <div class="section-label">Technical details:</div>
                        <pre class="tech-details"><code>{tech}</code></pre>
                        <div class="fix-box">
                            <div class="fix-title">Recommended repair:</div>
                            <div class="fix-text">{fix}</div>
                            {steps}
                        </div>
                    </div>
                </div>
                "#,
                idx = idx + 1,
                sev_class = sev_class,
                sev_label = sev_label,
                cat = escape_html(&issue.category),
                title = escape_html(&issue.title),
                status_class = status_class,
                status_label = status_label,
                desc = escape_html(&issue.description),
                fix_err = fix_error_html,
                tech = escape_html(&issue.technical_details),
                fix = escape_html(&issue.recommended_fix),
                steps = steps_html,
            ));
        }
    }

    let diff_html = if let Some(diff) = scan_diff {
        let delta = diff.health_score_delta();
        let (delta_class, delta_text) = if delta > 0 {
            ("badge-success", format!("+{delta} health"))
        } else if delta < 0 {
            ("badge-crit", format!("{delta} health"))
        } else {
            ("badge-cat", "No score change".to_string())
        };
        let mut lists = String::new();
        if !diff.resolved.is_empty() {
            lists.push_str("<div class=\"steps-title\">Resolved since last scan:</div><ul class=\"steps-list\">");
            for item in &diff.resolved {
                lists.push_str(&format!(
                    "<li>{} <code>{}</code></li>",
                    escape_html(&item.title),
                    escape_html(&item.id)
                ));
            }
            lists.push_str("</ul>");
        }
        if !diff.new.is_empty() {
            lists.push_str(
                "<div class=\"steps-title\">New since last scan:</div><ul class=\"steps-list\">",
            );
            for item in &diff.new {
                lists.push_str(&format!(
                    "<li>{} <code>{}</code></li>",
                    escape_html(&item.title),
                    escape_html(&item.id)
                ));
            }
            lists.push_str("</ul>");
        }
        format!(
            r#"
    <section class="section">
        <div class="card">
            <div class="issue-header" style="margin-bottom: 8px;">
                <h2 class="section-heading" style="margin-bottom: 0;">Changes Since Last Scan</h2>
                <span class="badge {delta_class}">{delta_text}</span>
            </div>
            <p class="meta-text">{summary}</p>
            {lists}
        </div>
    </section>
            "#,
            delta_class = delta_class,
            delta_text = escape_html(&delta_text),
            summary = escape_html(&diff.summary_line()),
            lists = lists,
        )
    } else {
        String::new()
    };

    let mut audit_html = String::new();
    if !audit_entries.is_empty() {
        let mut rows = String::new();
        for entry in audit_entries {
            let status_badge = match entry.status.as_str() {
                "SUCCESS" => "<span class=\"badge badge-success\">SUCCESS</span>",
                "FAILED" => "<span class=\"badge badge-crit\">FAILED</span>",
                "WARNING" => "<span class=\"badge badge-warn\">WARNING</span>",
                "DRYRUN" => "<span class=\"badge badge-warn\">DRYRUN</span>",
                "CANCELLED" => "<span class=\"badge badge-warn\">CANCELLED</span>",
                "PARTIAL" => "<span class=\"badge badge-warn\">PARTIAL</span>",
                "STARTED" => "<span class=\"badge badge-warn\">STARTED</span>",
                _ => "<span class=\"badge badge-info\">INFO</span>",
            };
            rows.push_str(&format!(
                "<tr><td><code>{}</code></td><td><span class=\"badge badge-cat\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td class=\"text-muted\">{}</td></tr>",
                escape_html(&entry.timestamp),
                escape_html(&entry.action_type),
                escape_html(&entry.module_id),
                escape_html(&entry.title),
                status_badge,
                escape_html(&entry.details)
            ));
        }
        audit_html = format!(
            r#"
            <section class="section">
                <h2 class="section-heading">Audit &amp; Repair Log</h2>
                <div class="card table-card">
                    <table class="audit-table">
                        <thead>
                            <tr>
                                <th>Timestamp</th>
                                <th>Action</th>
                                <th>Module</th>
                                <th>Title</th>
                                <th>Status</th>
                                <th>Details</th>
                            </tr>
                        </thead>
                        <tbody>
                            {}
                        </tbody>
                    </table>
                </div>
            </section>
            "#,
            rows
        );
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WinMedic Diagnostic Report – {hostname}</title>
<style>
    :root {{
        --bg-deep: #0f172a;
        --bg-card: #1e293b;
        --bg-card-hover: #24344d;
        --border: #334155;
        --text-main: #f8fafc;
        --text-muted: #94a3b8;
        --cyan: #00d2ff;
        --emerald: #10b981;
        --coral: #ef4444;
        --amber: #f59e0b;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
        background-color: var(--bg-deep);
        color: var(--text-main);
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        line-height: 1.6;
        padding: 32px 16px;
    }}
    .container {{
        max-width: 1100px;
        margin: 0 auto;
    }}
    header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 20px;
        padding-bottom: 24px;
        border-bottom: 1px solid var(--border);
        margin-bottom: 32px;
    }}
    .brand {{
        display: flex;
        align-items: center;
        gap: 12px;
    }}
    .logo-icon svg {{
        display: block;
        width: 44px;
        height: 44px;
    }}
    h1 {{
        font-size: 26px;
        font-weight: 700;
        color: var(--text-main);
        letter-spacing: -0.5px;
    }}
    .meta-text {{
        color: var(--text-muted);
        font-size: 14px;
    }}
    .health-badge-container {{
        display: flex;
        align-items: center;
        gap: 16px;
        background: var(--bg-card);
        padding: 12px 24px;
        border-radius: 12px;
        border: 1px solid var(--border);
    }}
    .health-score {{
        font-size: 36px;
        font-weight: 800;
        color: {health_color};
    }}
    .stats-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 16px;
        margin-bottom: 32px;
    }}
    .stat-card {{
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 20px;
        text-align: center;
    }}
    .stat-val {{
        font-size: 28px;
        font-weight: 700;
        margin-top: 4px;
    }}
    .stat-label {{
        color: var(--text-muted);
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}
    .val-crit {{ color: var(--coral); }}
    .val-warn {{ color: var(--amber); }}
    .val-fixed {{ color: var(--emerald); }}
    .val-cyan {{ color: var(--cyan); }}
    .section {{
        margin-bottom: 40px;
    }}
    .section-heading {{
        font-size: 20px;
        font-weight: 700;
        margin-bottom: 16px;
        display: flex;
        align-items: center;
        gap: 8px;
    }}
    .card {{
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 24px;
        margin-bottom: 16px;
    }}
    .issue-card {{
        border-left: 4px solid var(--border);
        transition: background-color 0.15s ease;
    }}
    .issue-card:hover {{
        background-color: var(--bg-card-hover);
    }}
    .issue-header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        margin-bottom: 14px;
    }}
    .issue-title-group {{
        display: flex;
        align-items: center;
        flex-wrap: wrap;
        gap: 10px;
    }}
    .issue-number {{
        font-weight: 700;
        color: var(--text-muted);
        font-size: 14px;
    }}
    .issue-title {{
        font-size: 17px;
        font-weight: 600;
        color: var(--text-main);
    }}
    .badge {{
        display: inline-block;
        padding: 3px 10px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.3px;
    }}
    .badge-crit {{ background: rgba(239, 68, 68, 0.2); color: var(--coral); border: 1px solid var(--coral); }}
    .badge-warn {{ background: rgba(245, 158, 11, 0.2); color: var(--amber); border: 1px solid var(--amber); }}
    .badge-info {{ background: rgba(0, 210, 255, 0.2); color: var(--cyan); border: 1px solid var(--cyan); }}
    .badge-cat {{ background: rgba(148, 163, 184, 0.15); color: var(--text-muted); }}
    .badge-success {{ background: rgba(16, 185, 129, 0.2); color: var(--emerald); border: 1px solid var(--emerald); }}
    .status-pill {{
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 13px;
        font-weight: 700;
    }}
    .status-fixed {{ background: rgba(16, 185, 129, 0.2); color: var(--emerald); }}
    .status-failed {{ background: rgba(239, 68, 68, 0.2); color: var(--coral); }}
    .status-restart {{ background: rgba(245, 158, 11, 0.2); color: var(--amber); }}
    .status-open {{ background: rgba(148, 163, 184, 0.2); color: var(--text-muted); }}
    .issue-desc {{
        font-size: 15px;
        color: #cbd5e1;
        margin-bottom: 14px;
    }}
    .error-banner {{
        background: rgba(239, 68, 68, 0.15);
        border-left: 3px solid var(--coral);
        padding: 10px 14px;
        border-radius: 6px;
        color: var(--coral);
        font-size: 14px;
        margin-bottom: 14px;
    }}
    .section-label {{
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        color: var(--text-muted);
        font-weight: 600;
        margin-bottom: 6px;
    }}
    .tech-details {{
        background: #090d16;
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 12px;
        font-family: Consolas, Monaco, "Courier New", monospace;
        font-size: 13px;
        color: #38bdf8;
        overflow-x: auto;
        margin-bottom: 14px;
        white-space: pre-wrap;
        word-break: break-all;
    }}
    .fix-box {{
        background: rgba(0, 210, 255, 0.05);
        border: 1px solid rgba(0, 210, 255, 0.2);
        border-radius: 8px;
        padding: 14px;
    }}
    .fix-title {{
        font-weight: 700;
        color: var(--cyan);
        font-size: 14px;
        margin-bottom: 4px;
    }}
    .fix-text {{
        color: var(--text-main);
        font-size: 14px;
        margin-bottom: 8px;
    }}
    .steps-title {{
        font-size: 13px;
        font-weight: 600;
        color: var(--text-muted);
        margin-top: 8px;
        margin-bottom: 4px;
    }}
    .steps-list {{
        padding-left: 20px;
        font-size: 13px;
        color: #cbd5e1;
    }}
    .steps-list li {{
        margin-bottom: 2px;
    }}
    .empty-state {{
        text-align: center;
        padding: 48px 24px;
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
    }}
    .empty-icon {{
        font-size: 48px;
        color: var(--emerald);
        margin-bottom: 12px;
    }}
    .table-card {{
        padding: 0;
        overflow-x: auto;
    }}
    .audit-table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 14px;
        text-align: left;
    }}
    .audit-table th, .audit-table td {{
        padding: 12px 16px;
        border-bottom: 1px solid var(--border);
    }}
    .audit-table th {{
        background: #141f33;
        color: var(--text-muted);
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}
    .audit-table tr:hover td {{
        background: var(--bg-card-hover);
    }}
    footer {{
        text-align: center;
        padding-top: 32px;
        border-top: 1px solid var(--border);
        color: var(--text-muted);
        font-size: 13px;
    }}
</style>
</head>
<body>
<div class="container">
    <header>
        <div class="brand">
            <div class="logo-icon">{logo}</div>
            <div>
                <h1>WinMedic Diagnostic Report</h1>
                <div class="meta-text">System: <strong>{hostname}</strong> │ Generated: {timestamp}</div>
            </div>
        </div>
        <div class="health-badge-container">
            <div>
                <div class="stat-label">Health Score</div>
                <div class="meta-text">System health</div>
            </div>
            <div class="health-score">{health_score}<span style="font-size: 18px; font-weight: 500; color: var(--text-muted);">/100</span></div>
        </div>
    </header>

    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-label">Findings</div>
            <div class="stat-val val-cyan">{total_issues}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Critical faults</div>
            <div class="stat-val val-crit">{crit_count}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">Warnings</div>
            <div class="stat-val val-warn">{warn_count}</div>
        </div>
        <div class="stat-card">
            <div class="stat-label">{counts_label}</div>
            <div class="stat-val"><span class="val-fixed">{fixed_count}</span> <span style="font-size: 16px; color: var(--text-muted);">/ {waiting}{open_count}</span></div>
        </div>
    </div>

    {diff_html}

    <section class="section">
        <h2 class="section-heading">Diagnostic Findings &amp; Analysis</h2>
        {archived_html}
        {not_checked_html}
        {issues_html}
    </section>

    {audit_html}

    <footer>
        Generated with <strong>WinMedic v{version}</strong> – Advanced Windows Self-Healing &amp; Diagnostics
    </footer>
</div>
</body>
</html>
"#,
        logo = LOGO_SVG,
        hostname = escape_html(&hostname),
        timestamp = timestamp,
        health_color = health_color,
        health_score = health_score,
        total_issues = issues.len(),
        crit_count = crit_count,
        warn_count = warn_count,
        counts_label = counts_label,
        fixed_count = fixed_count,
        waiting = waiting,
        open_count = open_count,
        archived_html = archived_note(archived)
            .map(|note| format!("<p class=\"meta-text\">{note}</p>"))
            .unwrap_or_default(),
        not_checked_html = not_checked
            .iter()
            .map(|note| format!(
                "<p class=\"meta-text\" style=\"color: var(--amber); margin-bottom: 12px;\"><strong>{}</strong></p>",
                escape_html(note)
            ))
            .collect::<String>(),
        issues_html = issues_html,
        diff_html = diff_html,
        audit_html = audit_html,
        version = env!("CARGO_PKG_VERSION"),
    )
}
