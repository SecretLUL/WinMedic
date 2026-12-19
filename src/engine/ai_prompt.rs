//! Compact, privacy-redacted diagnostic prompt builder for AI assistants.
//!
//! Formats WinMedic scan findings, optional [`ScanDiff`] changes, and system
//! context into a structured, token-efficient Markdown prompt ready to paste
//! into ChatGPT, Claude, Gemini, or any other troubleshooting assistant.
//!
//! All host metadata (Windows build, architecture, user/computer identity) is
//! injected via [`AiPromptContext`] so unit tests are 100% deterministic and
//! never read host environment variables or the registry.

use crate::engine::issue::{BY_HAND, Issue, Severity};
use crate::engine::scan_diff::ScanDiff;
use crate::utils::crash_report::Identity;
use std::fmt::Write as _;

/// Maximum number of resolved or new items listed individually in the diff
/// section before collapsing the remainder into `(+N more)`.
const MAX_DIFF_ITEMS: usize = 6;

/// Maximum number of characters kept for a single finding's plain description.
const MAX_DESCRIPTION_CHARS: usize = 320;

/// Technical-details budget for high-signal diagnostic findings (advice-only,
/// crash/BSOD/TDR/CPU throttle, WHEA hardware, storage/SMART/ESP/WinRE, and
/// failed repairs).
const DIAGNOSTIC_DETAIL_MAX_LINES: usize = 18;
const DIAGNOSTIC_DETAIL_MAX_CHARS: usize = 1400;

/// Technical-details budget for routine auto-fixable findings (caches, temp
/// bloat, etc.) to keep the prompt compact and token-efficient.
const ROUTINE_DETAIL_MAX_LINES: usize = 6;
const ROUTINE_DETAIL_MAX_CHARS: usize = 420;

/// Maximum number of manual/next steps included per finding.
const MAX_STEPS_PER_FINDING: usize = 4;

/// System metadata and privacy identity injected into [`build_ai_prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiPromptContext {
    pub winmedic_version: String,
    pub windows_build: String,
    pub architecture: String,
    pub identity: Identity,
}

impl AiPromptContext {
    /// Collect context from the live machine (`windows_build`, CPU arch, and
    /// signed-in user/computer identity for redaction).
    pub fn for_this_pc() -> Self {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "x64 (x86_64)".to_string(),
            "aarch64" => "ARM64 (aarch64)".to_string(),
            "x86" => "x86".to_string(),
            other => other.to_string(),
        };
        Self {
            winmedic_version: env!("CARGO_PKG_VERSION").to_string(),
            windows_build: crate::utils::crash_log::windows_build(),
            architecture,
            identity: Identity::of_this_pc(),
        }
    }
}

/// Inputs required to build an AI troubleshooting prompt from a scan or
/// post-repair session.
#[derive(Debug, Clone, Copy)]
pub struct AiPromptInput<'a> {
    pub issues: &'a [Issue],
    pub health_score: u8,
    pub scan_diff: Option<&'a ScanDiff>,
    pub not_checked: &'a [String],
    pub archived_count: usize,
}

/// Build a structured, privacy-redacted Markdown prompt optimized for pasting
/// into an AI assistant.
pub fn build_ai_prompt(input: &AiPromptInput<'_>, ctx: &AiPromptContext) -> String {
    let mut out = String::with_capacity(2048);

    // 1. Clear prompt header for the AI assistant.
    out.push_str(
        "Help me diagnose and fix this Windows PC based on this WinMedic scan.\n\
         Focus on root causes, prioritize open manual/advice-only and hardware/stability/security \
         findings (stop codes, WHEA, SMART/storage, NVMe/SSD reliability, BitLocker, GPU TDR, \
         Vulkan ICD, Audio APO crashes, CPU throttling, low virtual memory (OOM), Modern Standby \
         wake loops, active sleep blockers, battery wear, UAC/Registry.pol, orphaned antivirus, \
         Secure Boot 2026 CA rollover, HVCI driver blockers, firewall lockouts, offline recent \
         boot drivers, and crash timeline), and give concise step-by-step instructions.\n\n",
    );

    // Categorize findings without mutating the caller's slice.
    let mut open: Vec<&Issue> = Vec::new();
    let mut fixed: Vec<&Issue> = Vec::new();
    let mut restart_pending: Vec<&Issue> = Vec::new();

    for issue in input.issues {
        if issue.is_fixed || issue.nothing_to_remove.is_some() {
            fixed.push(issue);
        } else if issue.is_reboot_pending {
            restart_pending.push(issue);
        } else {
            open.push(issue);
        }
    }

    let crit_count = open
        .iter()
        .filter(|i| i.severity == Severity::Critical)
        .count();
    let warn_count = open
        .iter()
        .filter(|i| i.severity == Severity::Warning)
        .count();
    let info_count = open.iter().filter(|i| i.severity == Severity::Info).count();
    let advice_count = open.iter().filter(|i| i.advice_only).count();

    // 2. System context block.
    out.push_str("## System Context\n");
    let _ = writeln!(out, "- WinMedic: v{}", ctx.winmedic_version);
    let _ = writeln!(
        out,
        "- Windows: {} ({})",
        collapse_whitespace(&ctx.windows_build),
        collapse_whitespace(&ctx.architecture)
    );
    let _ = writeln!(out, "- Health score: {}/100", input.health_score);
    let mut summary_parts = vec![format!(
        "{} open ({} critical, {} warning, {} info; {} advice-only/manual)",
        open.len(),
        crit_count,
        warn_count,
        info_count,
        advice_count
    )];
    if !fixed.is_empty() {
        summary_parts.push(format!("{} fixed", fixed.len()));
    }
    if !restart_pending.is_empty() {
        summary_parts.push(format!("{} waiting for restart", restart_pending.len()));
    }
    if input.archived_count > 0 {
        summary_parts.push(format!("{} archived (omitted)", input.archived_count));
    }
    let _ = writeln!(out, "- Findings: {}", summary_parts.join(", "));

    // 3. Before/after scan diff (if a previous scan snapshot existed).
    if let Some(diff) = input.scan_diff {
        out.push_str("\n## Changes Since Last Scan\n");
        let delta = diff.health_score_delta();
        let delta_str = if delta > 0 {
            format!("+{delta}")
        } else {
            delta.to_string()
        };
        let _ = writeln!(
            out,
            "- Baseline ({}): {} resolved, {} still open, {} new (health {} -> {}, {})",
            diff.previous_timestamp,
            diff.resolved.len(),
            diff.persisting.len(),
            diff.new.len(),
            diff.previous_health_score,
            diff.current_health_score,
            delta_str
        );
        append_diff_list(&mut out, "Resolved", &diff.resolved);
        append_diff_list(&mut out, "New", &diff.new);
    }

    // 4. Incomplete checks (if any module left checks unverified).
    if !input.not_checked.is_empty() {
        out.push_str("\n## Incomplete Checks\n");
        for note in input.not_checked {
            let _ = writeln!(out, "- {}", collapse_whitespace(note));
        }
    }

    // 5. Open findings, prioritized so high-severity & advice/diagnostic issues come first.
    out.push_str("\n## Open Findings\n");
    if open.is_empty() {
        out.push_str("No open findings remain.\n");
    } else {
        open.sort_by_key(|issue| finding_priority_key(issue));
        for (idx, issue) in open.iter().enumerate() {
            let sev = match issue.severity {
                Severity::Critical => "CRITICAL",
                Severity::Warning => "WARNING",
                Severity::Info => "INFO",
            };
            let kind_tag = if issue.fix_error.is_some() {
                "REPAIR FAILED"
            } else if issue.advice_only {
                "ADVICE/MANUAL"
            } else {
                "AUTO-FIXABLE"
            };
            let _ = writeln!(
                out,
                "\n### {}. [{}] [{}] {} (`{}`, module: `{}`)",
                idx + 1,
                sev,
                kind_tag,
                collapse_whitespace(&issue.title),
                issue.id,
                issue.module_id
            );

            let desc = truncate_chars(
                &collapse_whitespace(&issue.description),
                MAX_DESCRIPTION_CHARS,
            );
            if !desc.is_empty() {
                let _ = writeln!(out, "- Summary: {desc}");
            }

            if let Some(ref err) = issue.fix_error {
                let _ = writeln!(out, "- Repair error: {}", collapse_whitespace(err));
            }

            let details = compact_technical_details(issue);
            if !details.is_empty() {
                out.push_str("- Details:\n");
                for line in details.lines() {
                    let _ = writeln!(out, "  {line}");
                }
            }

            let fix = collapse_whitespace(&issue.recommended_fix);
            if !fix.is_empty() {
                let _ = writeln!(out, "- Recommended action: {fix}");
            }

            if (issue.advice_only || issue.fix_error.is_some()) && !issue.fix_steps.is_empty() {
                let steps: Vec<String> = issue
                    .fix_steps
                    .iter()
                    .take(MAX_STEPS_PER_FINDING)
                    .map(|step| {
                        let clean = step.strip_prefix(BY_HAND).unwrap_or(step);
                        collapse_whitespace(clean)
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                if !steps.is_empty() {
                    let _ = writeln!(out, "- Steps: {}", steps.join(" | "));
                }
            }
        }
    }

    // 6. Compact context on repairs waiting for restart or already fixed.
    if !restart_pending.is_empty() || !fixed.is_empty() {
        out.push_str("\n## Already Handled in This Session\n");
        if !restart_pending.is_empty() {
            let titles: Vec<String> = restart_pending
                .iter()
                .map(|i| collapse_whitespace(&i.title))
                .collect();
            let _ = writeln!(
                out,
                "- Waiting for Windows restart ({}): {}",
                restart_pending.len(),
                titles.join("; ")
            );
        }
        if !fixed.is_empty() {
            let titles: Vec<String> = fixed
                .iter()
                .take(MAX_DIFF_ITEMS)
                .map(|i| collapse_whitespace(&i.title))
                .collect();
            let more = fixed.len().saturating_sub(MAX_DIFF_ITEMS);
            if more > 0 {
                let _ = writeln!(
                    out,
                    "- Fixed ({}): {} (+{} more)",
                    fixed.len(),
                    titles.join("; "),
                    more
                );
            } else {
                let _ = writeln!(out, "- Fixed ({}): {}", fixed.len(), titles.join("; "));
            }
        }
    }

    // 7. Compact CLI reference for coding agents (before final redaction).
    out.push_str(
        "\n## WinMedic CLI (for coding agents)\n\
         - Inspect full finding: `winmedic --show <id> --json --redact`\n\
         - Preview repair: `winmedic --dry-run --fix <id> --json`\n\
         - Repair & verify: `winmedic --fix <id> --verify --json` (pass `--allow-high-risk` only after explicit user confirmation)\n\
         - Backups & undo: `winmedic --backups --json` | `winmedic --rollback <id>`\n\
         - If this shell is not elevated, present the exact `winmedic` commands for the user to run as Administrator.\n",
    );

    // Final privacy redaction pass across the entire prompt (defense-in-depth).
    ctx.identity.scrub_for_sharing(&out)
}

/// Sort key for open findings:
/// 1. Severity (Critical -> Warning -> Info)
/// 2. Diagnostic priority (Failed repair / Advice-only / Hardware & stability first)
fn finding_priority_key(issue: &Issue) -> (u8, u8) {
    let sev_rank = match issue.severity {
        Severity::Critical => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    };
    let focus_rank = if issue.fix_error.is_some() {
        0
    } else if issue.advice_only {
        1
    } else if is_high_signal_diagnostic(issue) {
        2
    } else {
        3
    };
    (sev_rank, focus_rank)
}

/// Whether `issue` carries rich diagnostic signals (stop codes, WHEA, SMART,
/// storage/VSS/reliability/BitLocker, GPU TDR, Vulkan ICD, Audio APO crashes,
/// CPU throttle, low virtual memory (OOM), Modern Standby/battery, UAC/pol,
/// orphaned antivirus, Secure Boot 2026 CA, HVCI blockers, firewall lockouts,
/// offline rescue, crash timeline, or manual advice) that deserve the larger
/// technical-details budget.
fn is_high_signal_diagnostic(issue: &Issue) -> bool {
    if issue.advice_only || issue.fix_error.is_some() {
        return true;
    }
    matches!(
        issue.module_id.as_str(),
        "crash_analysis"
            | "whea"
            | "memory"
            | "storage"
            | "system_integrity"
            | "power_battery"
            | "offline"
    ) || issue.id.starts_with("crash_")
        || issue.id.starts_with("whea_")
        || issue.id.starts_with("storage_")
        || issue.id.starts_with("audio_apo_crash_")
        || issue.id.starts_with("dev_vulkan_")
        || issue.id.starts_with("power_")
        || issue.id.starts_with("tweak_temp_user_profile")
        || issue.id.starts_with("tweak_bcd_")
        || issue.id.starts_with("tweak_uac_")
        || issue.id.starts_with("tweak_pol_")
        || issue.id.starts_with("tweak_secure_boot_")
        || issue.id.starts_with("tweak_hvci_")
        || issue.id.starts_with("tweak_firewall_")
        || issue.id.starts_with("offline_")
}

/// Extract clean, compact, non-empty technical detail lines within a bounded
/// character & line budget.
fn compact_technical_details(issue: &Issue) -> String {
    let (max_lines, max_chars) = if is_high_signal_diagnostic(issue) {
        (DIAGNOSTIC_DETAIL_MAX_LINES, DIAGNOSTIC_DETAIL_MAX_CHARS)
    } else {
        (ROUTINE_DETAIL_MAX_LINES, ROUTINE_DETAIL_MAX_CHARS)
    };

    let mut kept = Vec::new();
    let mut total_chars = 0usize;
    let mut truncated = false;

    for raw in issue.technical_details.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if kept.len() >= max_lines {
            truncated = true;
            break;
        }
        let line_chars = line.chars().count();
        let added = line_chars + usize::from(!kept.is_empty());
        if total_chars + added > max_chars {
            let remaining = max_chars.saturating_sub(total_chars + 1);
            if remaining >= 24 {
                kept.push(truncate_chars(line, remaining));
            }
            truncated = true;
            break;
        }
        total_chars += added;
        kept.push(line.to_string());
    }

    if truncated && !kept.is_empty() {
        kept.push("... (truncated for brevity)".to_string());
    }
    kept.join("\n")
}

fn append_diff_list(
    out: &mut String,
    label: &str,
    items: &[crate::engine::scan_diff::SnapshotIssue],
) {
    if items.is_empty() {
        return;
    }
    let names: Vec<String> = items
        .iter()
        .take(MAX_DIFF_ITEMS)
        .map(|i| collapse_whitespace(&i.title))
        .collect();
    let more = items.len().saturating_sub(MAX_DIFF_ITEMS);
    if more > 0 {
        let _ = writeln!(out, "- {label}: {} (+{more} more)", names.join("; "));
    } else {
        let _ = writeln!(out, "- {label}: {}", names.join("; "));
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::issue::RiskScore;
    use crate::engine::scan_diff::ScanSnapshot;

    fn test_ctx() -> AiPromptContext {
        AiPromptContext {
            winmedic_version: "0.19.0".to_string(),
            windows_build: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
            architecture: "x64 (x86_64)".to_string(),
            identity: Identity {
                profile: r"C:\Users\AliceDev".to_string(),
                user: "AliceDev".to_string(),
                computer: "WORKSTATION-99".to_string(),
                domain: String::new(),
            },
        }
    }

    fn issue(id: &str, module_id: &str, title: &str, severity: Severity, details: &str) -> Issue {
        Issue::new(
            id,
            module_id,
            title,
            "Diagnostics",
            severity,
            RiskScore::Low,
            "Short summary.",
            details,
            "Suggested action.",
            vec!["By hand: Inspect driver version.".to_string()],
        )
    }

    #[test]
    fn prompt_includes_header_injected_system_context_and_scan_diff() {
        let prev = ScanSnapshot::from_issues_at(
            &[
                issue(
                    "net_dns_failure",
                    "network",
                    "DNS resolution failed",
                    Severity::Warning,
                    "DNS error",
                ),
                issue(
                    "crash_gpu_tdr_resets",
                    "crash_analysis",
                    "Graphics driver reset (TDR)",
                    Severity::Warning,
                    "Display Event 4101",
                ),
            ],
            70,
            "2026-12-12 09:00:00",
        );

        let tdr = issue(
            "crash_gpu_tdr_resets",
            "crash_analysis",
            "Graphics driver reset (TDR)",
            Severity::Warning,
            "Display Event 4101: 4 resets in 30 days (nvlddmkm)\nTimeline (7 days before first crash):\n- Driver installed: nvlddmkm.sys 566.14",
        )
        .with_advice_only();

        let curr =
            ScanSnapshot::from_issues_at(std::slice::from_ref(&tdr), 85, "2026-12-12 10:00:00");
        let diff = prev.diff_against(&curr);

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[tdr],
                health_score: 85,
                scan_diff: Some(&diff),
                not_checked: &["BitLocker status could not be checked.".to_string()],
                archived_count: 1,
            },
            &test_ctx(),
        );

        assert!(prompt.starts_with("Help me diagnose and fix this Windows PC"));
        assert!(prompt.contains("Windows 11 Pro 25H2, build 26200.9550 (x64 (x86_64))"));
        assert!(prompt.contains("Health score: 85/100"));
        assert!(prompt.contains("1 archived (omitted)"));
        assert!(prompt.contains("## Changes Since Last Scan"));
        assert!(prompt.contains("1 resolved, 1 still open, 0 new (health 70 -> 85, +15)"));
        assert!(prompt.contains("Resolved: DNS resolution failed"));
        assert!(prompt.contains("## Incomplete Checks"));
        assert!(prompt.contains("BitLocker status could not be checked."));
        assert!(prompt.contains("[WARNING] [ADVICE/MANUAL] Graphics driver reset (TDR)"));
        assert!(prompt.contains("Display Event 4101: 4 resets"));
        assert!(prompt.contains("nvlddmkm.sys 566.14"));
        assert!(prompt.contains("Steps: Inspect driver version."));
    }

    #[test]
    fn prompt_strictly_redacts_user_computer_and_profile_paths() {
        let mut temp_profile = issue(
            "tweak_temp_user_profile",
            "tweaks",
            "Signed in with temporary profile for AliceDev on WORKSTATION-99",
            Severity::Critical,
            "Original profile: C:\\Users\\AliceDev.bak\\Desktop\nActive path: c:\\users\\alicedev\\AppData\\Local\nForward: C:/Users/AliceDev/Documents\nOther account: D:\\Users\\BobAdmin\\Logs\\trace.log\nBuilt-in: C:\\Users\\Public\\Downloads and C:\\Users\\Default\\NTUSER.DAT\nHost: WORKSTATION-99\\AliceDev",
        )
        .with_advice_only();
        temp_profile.description =
            "Windows loaded a temporary profile on WORKSTATION-99 instead of C:\\Users\\AliceDev."
                .to_string();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[temp_profile],
                health_score: 50,
                scan_diff: None,
                not_checked: &[
                    "Failed to inspect C:\\Users\\AliceDev\\AppData on WORKSTATION-99".to_string(),
                ],
                archived_count: 0,
            },
            &test_ctx(),
        );

        let lower = prompt.to_lowercase();
        assert!(!lower.contains("alicedev"), "username leaked:\n{prompt}");
        assert!(
            !lower.contains("workstation-99"),
            "computer name leaked:\n{prompt}"
        );
        assert!(
            !lower.contains("bobadmin"),
            "other user profile leaked:\n{prompt}"
        );
        assert!(prompt.contains("%USERPROFILE%"), "{prompt}");
        assert!(prompt.contains("<computer>"), "{prompt}");
        assert!(prompt.contains("<user>"), "{prompt}");
        assert!(
            prompt.contains(r"D:\Users\<user>\Logs\trace.log"),
            "other account path should be redacted cleanly:\n{prompt}"
        );
        assert!(
            prompt.contains(r"C:\Users\Public\Downloads"),
            "Public folder should stay readable:\n{prompt}"
        );
        assert!(
            prompt.contains(r"C:\Users\Default\NTUSER.DAT"),
            "Default folder should stay readable:\n{prompt}"
        );
    }

    #[test]
    fn prompt_preserves_bak_suffix_for_other_user_temp_profile_and_handles_unicode_case() {
        let ctx = AiPromptContext {
            winmedic_version: "0.19.0".to_string(),
            windows_build: "Windows 11 Pro 25H2, build 26200.9550".to_string(),
            architecture: "x64".to_string(),
            identity: Identity {
                profile: "C:\\Users\\\u{130}brahim".to_string(),
                user: "\u{130}brahim".to_string(),
                computer: "PC-ANKARA".to_string(),
                domain: String::new(),
            },
        };
        let finding = issue(
            "tweak_temp_user_profile",
            "tweaks",
            "Temporary profile active",
            Severity::Critical,
            "Profile: C:\\Users\\JaneDoe.bak\nCurrent: C:\\USERS\\\u{130}BRAHIM\\Desktop on pc-ankara",
        )
        .with_advice_only();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[finding],
                health_score: 60,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &ctx,
        );

        assert!(!prompt.contains("JaneDoe"), "{prompt}");
        assert!(!prompt.contains("BRAHIM"), "{prompt}");
        assert!(!prompt.to_lowercase().contains("pc-ankara"), "{prompt}");
        assert!(prompt.contains(r"C:\Users\<user>.bak"), "{prompt}");
        assert!(prompt.contains(r"%USERPROFILE%\Desktop"), "{prompt}");
    }

    #[test]
    fn prompt_prioritizes_advice_and_preserves_bsod_whea_smart_cpu_details_while_trimming_noise() {
        let noisy_lines = (1..=30)
            .map(|i| format!("Temp file {i}: C:\\Windows\\Temp\\file_{i}.tmp"))
            .collect::<Vec<_>>()
            .join("\n");
        let routine = issue(
            "storage_temp_bloat",
            "system_cleaner",
            "Temporary files bloat",
            Severity::Warning,
            &noisy_lines,
        );

        let bsod_whea = issue(
            "crash_bsod_recurring",
            "crash_analysis",
            "Recurring BSOD stop codes",
            Severity::Critical,
            "Stop code: 0x00000124 (WHEA_UNCORRECTABLE_ERROR)\nWHEA Event 18: APIC ID 4\nCPU Event 37: Firmware throttled\nAC PROCTHROTTLEMAX: 65%\nSMART: Reallocated sectors = 12",
        )
        .with_advice_only();

        let mut already_fixed = issue(
            "net_ncsi_probing_disabled",
            "network",
            "NCSI active probing disabled",
            Severity::Warning,
            "EnableActiveProbing = 0",
        );
        already_fixed.is_fixed = true;

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[routine, bsod_whea, already_fixed],
                health_score: 55,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &test_ctx(),
        );

        // Critical advice-only finding appears before warning routine finding.
        let bsod_pos = prompt.find("Recurring BSOD stop codes").unwrap();
        let temp_pos = prompt.find("Temporary files bloat").unwrap();
        assert!(bsod_pos < temp_pos);

        // Diagnostic details preserved intact.
        assert!(prompt.contains("0x00000124 (WHEA_UNCORRECTABLE_ERROR)"));
        assert!(prompt.contains("WHEA Event 18: APIC ID 4"));
        assert!(prompt.contains("CPU Event 37: Firmware throttled"));
        assert!(prompt.contains("AC PROCTHROTTLEMAX: 65%"));
        assert!(prompt.contains("SMART: Reallocated sectors = 12"));

        // Noisy routine finding truncated cleanly without blowing token budget.
        assert!(prompt.contains("... (truncated for brevity)"));
        assert!(!prompt.contains("file_30.tmp"));

        // Fixed finding summarized concisely without repeating its technical details.
        assert!(prompt.contains("## Already Handled in This Session"));
        assert!(prompt.contains("Fixed (1): NCSI active probing disabled"));
        assert!(!prompt.contains("EnableActiveProbing = 0"));
    }

    #[test]
    fn prompt_surfaces_new_high_signal_diagnostics_with_full_detail_budget() {
        let long_fw_details = (1..=12)
            .map(|i| {
                format!("Firewall evidence line {i}: Profile=Public DefaultOutboundAction=Block")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let firewall = issue(
            "tweak_firewall_block_all_outbound",
            "tweaks",
            "Windows Firewall blocks all outbound traffic on Public profile",
            Severity::Critical,
            &long_fw_details,
        );
        let secure_boot = issue(
            "tweak_secure_boot_ca_rollover",
            "tweaks",
            "Secure Boot 2026 CA rollover failed (TPM-WMI 1796)",
            Severity::Critical,
            "UEFICA2023Status = InProgress\nUEFICA2023Error = 0x80070005\nTPM-WMI Event 1796",
        )
        .with_advice_only();
        let hvci = issue(
            "tweak_hvci_incompatible_drivers",
            "tweaks",
            "Memory Integrity (HVCI) blocked by incompatible driver",
            Severity::Warning,
            "Driver: oldguard.sys (oem42.inf) blocked by CodeIntegrity Event 3033",
        )
        .with_advice_only();
        let apo = issue(
            "audio_apo_crash_nahimicapo_12345678",
            "crash_analysis",
            "Audio enhancement driver NahimicAPO.dll crashed audiodg.exe 5 times",
            Severity::Warning,
            "Faulting process: audiodg.exe\nFaulting module: C:\\Program Files\\Vendor\\NahimicAPO.dll (v2.1.0.0)",
        )
        .with_advice_only();
        let vulkan = issue(
            "dev_vulkan_driver_rtx4080",
            "devices",
            "Active GPU Vulkan driver manifest is missing",
            Severity::Warning,
            "GPU: NVIDIA GeForce RTX 4080\nMissing ICD: nv-vk64.json",
        )
        .with_advice_only();
        let standby = issue(
            "power_modern_standby_wake_loop",
            "power_battery",
            "Modern Standby wake loop detected",
            Severity::Warning,
            "Kernel-Power 507 ExitReason=32\nPower-Troubleshooter Event 1 WakeSource=USB4 Root Router",
        )
        .with_advice_only();
        let battery = issue(
            "power_battery_wear",
            "power_battery",
            "Laptop battery wear is high (54% wear)",
            Severity::Critical,
            "DesignedCapacity: 60000 mWh\nFullChargedCapacity: 27600 mWh (54% wear)",
        )
        .with_advice_only();
        let offline_drv = issue(
            "offline_recent_boot_drivers",
            "offline",
            "Recently modified third-party boot-start driver(s) found",
            Severity::Critical,
            "Service: BadBootDrv (Start=0)\nImagePath: System32\\drivers\\badboot.sys",
        )
        .with_advice_only();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[
                    firewall,
                    secure_boot,
                    hvci,
                    apo,
                    vulkan,
                    standby,
                    battery,
                    offline_drv,
                ],
                health_score: 25,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &test_ctx(),
        );

        // Prompt header names the new diagnostic classes.
        assert!(prompt.contains("Vulkan ICD"));
        assert!(prompt.contains("Audio APO crashes"));
        assert!(prompt.contains("Secure Boot 2026 CA rollover"));
        assert!(prompt.contains("HVCI driver blockers"));
        assert!(prompt.contains("Modern Standby wake loops"));
        assert!(prompt.contains("battery wear"));

        // Non-advice firewall lockout still receives the 18-line high-signal budget (line 12 kept).
        assert!(prompt.contains("Firewall evidence line 12"));
        assert!(prompt.contains("TPM-WMI Event 1796"));
        assert!(prompt.contains("oldguard.sys (oem42.inf)"));
        assert!(prompt.contains("NahimicAPO.dll (v2.1.0.0)"));
        assert!(prompt.contains("nv-vk64.json"));
        assert!(prompt.contains("WakeSource=USB4 Root Router"));
        assert!(prompt.contains("FullChargedCapacity: 27600 mWh"));
        assert!(prompt.contains("badboot.sys"));
    }

    #[test]
    fn prompt_redacts_pii_in_power_requests_shell_folders_and_apo_paths() {
        let sleep_req = issue(
            "power_sleep_requests_active",
            "power_battery",
            "Active sleep blocker prevents idle sleep",
            Severity::Warning,
            "SYSTEM:\n[PROCESS] \\Device\\HarddiskVolume3\\Users\\AliceDev\\AppData\\Local\\SyncTool\\sync.exe\n[DRIVER] Realtek Audio on WORKSTATION-99",
        )
        .with_advice_only();
        let shell_folder = issue(
            "shell_folder_documents",
            "shell_folders",
            "Documents folder points to a missing path",
            Severity::Warning,
            "HKCU\\...\\User Shell Folders\\Personal = C:\\Users\\AliceDev\\OneDrive\\Documents\nOther user: D:\\Users\\BobAdmin\\Documents",
        );
        let apo = issue(
            "audio_apo_crash_customapo_abcdef01",
            "crash_analysis",
            "Custom APO crashed audiodg.exe",
            Severity::Warning,
            "Faulting module: C:\\Users\\AliceDev\\AppData\\Local\\AudioApp\\CustomAPO.dll on WORKSTATION-99",
        )
        .with_advice_only();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[sleep_req, shell_folder, apo],
                health_score: 70,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &test_ctx(),
        );

        let lower = prompt.to_lowercase();
        assert!(!lower.contains("alicedev"), "username leaked:\n{prompt}");
        assert!(!lower.contains("bobadmin"), "other user leaked:\n{prompt}");
        assert!(
            !lower.contains("workstation-99"),
            "computer name leaked:\n{prompt}"
        );
        assert!(prompt.contains("%USERPROFILE%"), "{prompt}");
        assert!(prompt.contains("<user>"), "{prompt}");
        assert!(prompt.contains("<computer>"), "{prompt}");
    }

    #[test]
    fn prompt_redacts_pii_in_oom_storage_reliability_bitlocker_and_uac_pol_findings() {
        let mut ctx = test_ctx();
        ctx.identity.domain = "CORPNET".to_string();

        let oom = issue(
            "crash_oom_virtual_memory",
            "crash_analysis",
            "Windows ran low on virtual memory (2 events in 30 days)",
            Severity::Warning,
            "Host: WORKSTATION-99 (CORPNET\\AliceDev, S-1-5-21-1234567890-2345678901-3456789012-1001)\nTop process: memoryhog.exe (C:\\Users\\AliceDev\\AppData\\Local\\Temp\\memoryhog.exe, 14.2 GiB)\nOther user: D:\\Users\\BobAdmin\\bin\\tool.exe",
        )
        .with_advice_only();
        let reliability = issue(
            "storage_reliability_nvme0",
            "storage",
            "NVMe SSD wear reached 92% on WORKSTATION-99",
            Severity::Critical,
            "Drive: NVMe SSD (owner path C:\\Users\\AliceDev\\notes.txt)\nWear: 92%, Uncorrected read errors: 4, Temp: 74 C (max 76 C)\nHost: WORKSTATION-99",
        )
        .with_advice_only();
        let bitlocker = issue(
            "storage_bitlocker_c",
            "storage",
            "BitLocker protection is suspended on C:",
            Severity::Warning,
            "Volume C: fully encrypted (100%), ProtectionStatus=0\nHint: backup saved in C:/Users/AliceDev/Documents/recovery-hint.txt and D:\\Users\\BobAdmin\\key.txt for AliceDev on CORPNET\\WORKSTATION-99",
        )
        .with_advice_only();
        let uac_pol_details = (1..=10)
            .map(|i| {
                format!("Policy evidence {i}: C:\\Users\\AliceDev\\pol_{i}.log on WORKSTATION-99")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let uac = issue(
            "tweak_uac_disabled",
            "tweaks",
            "User Account Control (EnableLUA) is disabled",
            Severity::Critical,
            &uac_pol_details,
        );
        let pol = issue(
            "tweak_pol_user_corrupt",
            "tweaks",
            "Local User Group Policy (Registry.pol) is corrupt",
            Severity::Warning,
            "Path: C:\\Windows\\System32\\GroupPolicy\\User\\Registry.pol\nBackup: C:\\Users\\BobAdmin\\backup\\Registry.pol\nSID: S-1-5-21-1234567890-2345678901-3456789012-1002",
        );
        let orphaned_av = issue(
            "tweak_orphaned_av_registration",
            "tweaks",
            "1 orphaned third-party antivirus registration(s) in Windows Security",
            Severity::Warning,
            "Product: OldGuard AV\nMissing executable(s): C:\\Users\\AliceDev\\AppData\\Local\\OldGuard\\av.exe, D:\\Users\\BobAdmin\\OldGuard\\svc.exe\nHost: WORKSTATION-99",
        )
        .with_advice_only();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[oom, reliability, bitlocker, uac, pol, orphaned_av],
                health_score: 40,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &ctx,
        );

        let lower = prompt.to_lowercase();
        assert!(!lower.contains("alicedev"), "username leaked:\n{prompt}");
        assert!(!lower.contains("bobadmin"), "other user leaked:\n{prompt}");
        assert!(
            !lower.contains("workstation-99"),
            "computer name leaked:\n{prompt}"
        );
        assert!(!lower.contains("corpnet"), "domain leaked:\n{prompt}");
        assert!(
            !prompt.contains("S-1-5-21-1234567890"),
            "SID leaked:\n{prompt}"
        );
        assert!(prompt.contains("%USERPROFILE%"), "{prompt}");
        assert!(prompt.contains("<user>"), "{prompt}");
        assert!(prompt.contains("<computer>"), "{prompt}");
        assert!(prompt.contains("<domain>"), "{prompt}");
        // Non-advice UAC finding keeps the 18-line diagnostic detail budget (line 10 preserved).
        assert!(prompt.contains("Policy evidence 10:"), "{prompt}");
        // Header mentions the new diagnostic classes.
        assert!(prompt.contains("low virtual memory (OOM)"), "{prompt}");
        assert!(prompt.contains("NVMe/SSD reliability"), "{prompt}");
        assert!(prompt.contains("BitLocker"), "{prompt}");
        assert!(prompt.contains("UAC/Registry.pol"), "{prompt}");
        assert!(prompt.contains("orphaned antivirus"), "{prompt}");
    }

    #[test]
    fn prompt_appends_compact_cli_agent_hints_without_leaking_identity() {
        let mut ctx = test_ctx();
        ctx.identity.domain = "CORPNET".to_string();

        let prompt = build_ai_prompt(
            &AiPromptInput {
                issues: &[],
                health_score: 100,
                scan_diff: None,
                not_checked: &[],
                archived_count: 0,
            },
            &ctx,
        );

        let open_pos = prompt
            .find("## Open Findings")
            .expect("open findings section");
        let cli_header = "## WinMedic CLI (for coding agents)";
        let cli_pos = prompt.find(cli_header).expect("CLI agent hints section");
        assert!(
            cli_pos > open_pos,
            "CLI hints section must be appended at the end"
        );

        let section = &prompt[cli_pos..];
        let required_tokens = [
            ("show", "winmedic --show <id> --json --redact"),
            ("dry-run fix", "winmedic --dry-run --fix <id> --json"),
            ("fix verify", "winmedic --fix <id> --verify --json"),
            ("high-risk gate", "--allow-high-risk"),
            ("backups", "winmedic --backups --json"),
            ("rollback", "winmedic --rollback <id>"),
        ];
        for (case, token) in required_tokens {
            assert!(
                section.contains(token),
                "missing CLI token for {case}: {token}\n{section}"
            );
        }

        // Keep the hint block compact and free of host identity / profile paths.
        assert!(
            section.lines().count() <= 6,
            "CLI hints exceeded line budget ({} lines):\n{section}",
            section.lines().count()
        );
        assert!(
            section.chars().count() <= 550,
            "CLI hints exceeded char budget ({} chars):\n{section}",
            section.chars().count()
        );

        let lower = section.to_lowercase();
        for (case, secret) in [
            ("user", "alicedev"),
            ("computer", "workstation-99"),
            ("domain", "corpnet"),
        ] {
            assert!(
                !lower.contains(secret),
                "CLI hints leaked {case}:\n{section}"
            );
        }
    }
}
