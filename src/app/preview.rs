//! Easy-mode repair impact forecast derived strictly from measured scan data.

use super::state::App;
use crate::engine::issue::{Issue, Severity};
pub use crate::engine::issue::{RepairBenefit as Benefit, RepairPace as Pace};
use crate::utils::fs_stats::format_bytes;

impl Benefit {
    /// Prefers typed `Issue::benefit`; falls back to ID matching for older saved scans.
    pub fn of(issue: &Issue) -> Option<Self> {
        issue.benefit.or_else(|| Self::legacy_of(issue))
    }

    fn legacy_of(issue: &Issue) -> Option<Self> {
        let id = issue.id.as_str();
        let svc = id.strip_prefix("tweak_svc_");
        Some(match id {
            "sys_dism_corrupt" | "sys_sfc_corrupt" => Benefit::SystemFiles,
            "sys_vss_disabled" | "sys_winre_disabled" => Benefit::Recovery,
            "sys_wmi_broken" | "tweak_policy_store_off" | "tweak_hosts_blocks_windows" => {
                Benefit::WindowsParts
            }
            "tweak_policy_wu_blocked"
            | "tweak_policy_no_auto_update"
            | "tweak_policy_wsus"
            | "net_winhttp_proxy_dead"
            | "wu_reset_components" => Benefit::Updates,
            _ if id.starts_with("wu_svc_disabled_")
                || matches!(svc, Some("usosvc" | "trustedinstaller")) =>
            {
                Benefit::Updates
            }
            _ if matches!(svc, Some("dhcp" | "dnscache" | "nsi" | "wcmsvc")) => Benefit::Internet,
            _ if svc.is_some() => Benefit::WindowsParts,
            "net_dns_failure" | "net_winsock_corrupt" | "net_proxy_active" => Benefit::Internet,
            _ if id.starts_with("net_no_dhcp_")
                || id.starts_with("net_adapter_off_")
                || id.starts_with("net_dns_unreachable_") =>
            {
                Benefit::Internet
            }
            _ if id.starts_with("dev_failed_")
                || id == crate::modules::devices::PRINT_QUEUE_STUCK
                || id.starts_with("tweak_dev_")
                || id.starts_with("tweak_drv_") =>
            {
                Benefit::Devices
            }
            _ if id.starts_with(crate::modules::opengl_driver::ID_PREFIX) => Benefit::OpenGl,
            "storage_dirty_bit" => Benefit::Disk,
            "clock_offset" => Benefit::Clock,
            _ if id.starts_with("reg_orphaned_")
                || id.starts_with("sched_orphaned_")
                || id.starts_with("sched_winmedic_") =>
            {
                Benefit::Leftovers
            }
            _ if id == "pagefile_disabled"
                || id.starts_with("pagefile_fixed_size_")
                || id == "tweak_svchost_split" =>
            {
                Benefit::Memory
            }
            "restart_overdue" if issue.severity == Severity::Warning => Benefit::FreshStart,
            _ => return None,
        })
    }
}

impl Pace {
    pub fn of(issue: &Issue) -> Self {
        issue.pace.unwrap_or_else(|| match issue.id.as_str() {
            "sys_dism_corrupt" | "sys_sfc_corrupt" | "storage_dirty_bit" => Pace::Long,
            "sys_clean_winsxs" => Pace::Minutes,
            _ => Pace::Quick,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPreview {
    pub freed_bytes: u64,
    pub frees_unmeasured: bool,
    pub benefits: Vec<Benefit>,
    pub health_after: u8,
    pub needs_restart: bool,
    pub pace: Pace,
}

impl RepairPreview {
    pub fn space_line(&self) -> Option<String> {
        match (self.freed_bytes, self.frees_unmeasured) {
            (0, false) => None,
            (0, true) => Some("Frees disk space".to_string()),
            (bytes, false) => Some(format!("Frees about {} of disk space", format_bytes(bytes))),
            (bytes, true) => Some(format!(
                "Frees at least {} of disk space",
                format_bytes(bytes)
            )),
        }
    }
}

fn health_score_after_repairs(issues: &[Issue]) -> u8 {
    let penalty: i32 = issues
        .iter()
        .filter(|i| !i.is_fixed && !i.will_repair())
        .map(|i| match i.severity {
            Severity::Critical => 25,
            Severity::Warning => 10,
            Severity::Info => 2,
        })
        .sum();
    (100 - penalty).clamp(0, 100) as u8
}

impl App {
    pub fn repair_preview(&self) -> RepairPreview {
        let planned: Vec<&Issue> = self.issues.iter().filter(|i| i.will_repair()).collect();
        let mut benefits: Vec<Benefit> = planned.iter().filter_map(|i| Benefit::of(i)).collect();
        benefits.sort();
        benefits.dedup();
        RepairPreview {
            freed_bytes: planned.iter().filter_map(|i| i.reclaimable_bytes).sum(),
            frees_unmeasured: planned
                .iter()
                .any(|i| i.frees_unmeasured || i.id == "sys_clean_winsxs"),
            benefits,
            health_after: health_score_after_repairs(&self.issues),
            needs_restart: planned.iter().any(|i| i.requires_reboot),
            pace: planned
                .iter()
                .map(|i| Pace::of(i))
                .max()
                .unwrap_or(Pace::Quick),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::test_helpers::test_issue;

    const GB: u64 = 1024 * 1024 * 1024;
    fn preview_of(issues: Vec<Issue>) -> RepairPreview {
        let mut app = App::new();
        app.issues = issues;
        app.repair_preview()
    }

    #[test]
    fn space_accounting_and_unmeasured_flags() {
        let mut unticked =
            test_issue("sys_clean_recycle_bin", "m", Severity::Info).with_reclaimable_bytes(5 * GB);
        unticked.is_selected = false;
        let mut done = test_issue("sys_clean_browser_cache", "m", Severity::Info)
            .with_reclaimable_bytes(3 * GB);
        done.is_fixed = true;
        let p = preview_of(vec![
            test_issue("storage_temp_bloat", "m", Severity::Warning).with_reclaimable_bytes(7 * GB),
            test_issue("sys_clean_system_temp", "m", Severity::Info).with_reclaimable_bytes(2 * GB),
            unticked,
            done,
        ]);
        assert_eq!(
            (p.freed_bytes, p.frees_unmeasured, p.space_line().is_some()),
            (9 * GB, false, true)
        );

        let unm = preview_of(vec![test_issue("sys_clean_winsxs", "m", Severity::Warning)]);
        assert_eq!(
            (
                unm.freed_bytes,
                unm.frees_unmeasured,
                unm.space_line().is_some()
            ),
            (0, true, true)
        );
        assert_eq!(
            preview_of(vec![test_issue("net_dns_failure", "m", Severity::Critical)]).space_line(),
            None
        );
    }

    #[test]
    fn benefits_pace_metadata_precedence_and_health_forecast() {
        for (id, sev, exp) in [
            ("wu_reboot_pending", Severity::Info, None),
            (
                "restart_overdue",
                Severity::Warning,
                Some(Benefit::FreshStart),
            ),
            ("restart_overdue", Severity::Info, None),
            (
                "dev_opengl_pci_ven_1002_dev_747e",
                Severity::Warning,
                Some(Benefit::OpenGl),
            ),
            (
                crate::modules::tweaks::WU_CHECK_HIDDEN,
                Severity::Info,
                None,
            ),
            (
                "tweak_policy_wu_blocked",
                Severity::Critical,
                Some(Benefit::Updates),
            ),
        ] {
            assert_eq!(Benefit::of(&test_issue(id, "m", sev)), exp, "{id}");
        }

        let mut advice = test_issue("dev_opengl_pci_ven_1002_dev_747e", "m", Severity::Warning)
            .with_advice_only();
        advice.is_selected = true;
        let mut rb =
            test_issue("pagefile_disabled", "m", Severity::Critical).with_requires_reboot(true);
        rb.is_selected = true;
        let p = preview_of(vec![
            test_issue("net_dns_failure", "m", Severity::Critical),
            test_issue("sys_dism_corrupt", "m", Severity::Critical),
            advice,
            rb,
        ]);
        assert_eq!(
            p.benefits,
            vec![Benefit::SystemFiles, Benefit::Internet, Benefit::Memory]
        );
        assert_eq!(
            (p.health_after, p.needs_restart, p.pace),
            (90, true, Pace::Long)
        );

        let typed = test_issue("future_id", "m", Severity::Warning)
            .with_benefit(Benefit::Updates)
            .with_pace(Pace::Minutes)
            .with_frees_unmeasured(true);
        let tp = preview_of(vec![typed]);
        assert_eq!(
            (tp.benefits, tp.pace, tp.frees_unmeasured),
            (vec![Benefit::Updates], Pace::Minutes, true)
        );
    }
}
