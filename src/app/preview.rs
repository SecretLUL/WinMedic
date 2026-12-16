//! What a repair run is expected to achieve, in the few words Easy mode uses.
//!
//! Everything here comes from what the scan measured, never from a guess: the
//! disk space is the sum of the sizes the cleanup checks counted, and each
//! "works again" line belongs to a repair that actually changes the thing it
//! names. A finding no repair can change — hardware errors, crash
//! history, a pending restart — promises nothing, so it adds no line.
//!
//! The one exception is how long the run takes ([`Pace`]): that is an
//! estimate, and it is worded as one.

use super::state::App;
use crate::engine::issue::{Issue, Severity};
pub use crate::engine::issue::{RepairBenefit as Benefit, RepairPace as Pace};
use crate::utils::fs_stats::format_bytes;

impl Benefit {
    /// What repairing `issue` brings that a user would notice, if anything.
    ///
    /// Reads the typed [`Issue::benefit`] metadata first, falling back to ID
    /// matching only for legacy deserialized JSON snapshots saved before
    /// `benefit` was recorded on findings.
    pub fn of(issue: &Issue) -> Option<Self> {
        if let Some(benefit) = issue.benefit {
            return Some(benefit);
        }
        Self::legacy_of(issue)
    }

    fn legacy_of(issue: &Issue) -> Option<Self> {
        let id = issue.id.as_str();
        let service = id.strip_prefix("tweak_svc_");
        Some(match id {
            "sys_dism_corrupt" | "sys_sfc_corrupt" => Benefit::SystemFiles,
            "sys_vss_disabled" | "sys_winre_disabled" => Benefit::Recovery,
            "sys_wmi_broken" | "tweak_policy_store_off" | "tweak_hosts_blocks_windows" => {
                Benefit::WindowsParts
            }
            // Only a policy that stops updates. 'Check for updates' switched
            // off by policy (`tweak_policy_wu_check_hidden`) stops none, so
            // removing it promises nothing here.
            "tweak_policy_wu_blocked"
            | "tweak_policy_no_auto_update"
            | "tweak_policy_wsus"
            | "net_winhttp_proxy_dead"
            | "wu_reset_components" => Benefit::Updates,
            _ if id.starts_with("wu_svc_disabled_") => Benefit::Updates,
            _ if matches!(service, Some("usosvc" | "trustedinstaller")) => Benefit::Updates,
            _ if matches!(service, Some("dhcp" | "dnscache" | "nsi" | "wcmsvc")) => {
                Benefit::Internet
            }
            _ if service.is_some() => Benefit::WindowsParts,
            "net_dns_failure" | "net_winsock_corrupt" | "net_proxy_active" => Benefit::Internet,
            _ if id.starts_with("net_no_dhcp_")
                || id.starts_with("net_adapter_off_")
                || id.starts_with("net_dns_unreachable_") =>
            {
                Benefit::Internet
            }
            // A missing driver is only looked for again, which promises nothing.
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
            // The same finding is advice only when Fast Startup is already off;
            // only the warning turns it off.
            "restart_overdue" if issue.severity == Severity::Warning => Benefit::FreshStart,
            _ => return None,
        })
    }
}

impl Pace {
    /// How long repairing `issue` takes.
    ///
    /// Reads [`Issue::pace`] first, falling back to ID matching only for legacy
    /// deserialized JSON snapshots without explicit pace metadata.
    pub fn of(issue: &Issue) -> Self {
        if let Some(pace) = issue.pace {
            return pace;
        }
        match issue.id.as_str() {
            "sys_dism_corrupt" | "sys_sfc_corrupt" | "storage_dirty_bit" => Pace::Long,
            "sys_clean_winsxs" => Pace::Minutes,
            _ => Pace::Quick,
        }
    }
}

/// The repair run the Repair button would start, told in advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPreview {
    /// Disk space the ticked cleanups measured.
    pub freed_bytes: u64,
    /// A ticked cleanup frees space it could not measure beforehand, so
    /// [`Self::freed_bytes`] is a lower bound.
    pub frees_unmeasured: bool,
    pub benefits: Vec<Benefit>,
    /// The health score the page will show once every ticked repair worked.
    pub health_after: u8,
    /// At least one ticked repair only takes effect after a restart.
    pub needs_restart: bool,
    /// How long the run takes: as long as its slowest repair.
    pub pace: Pace,
}

impl RepairPreview {
    /// "Frees about 9.00 GB of disk space", or nothing when nothing is freed.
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

/// Health score once every issue scheduled for repair has been fixed,
/// matching [`crate::engine::runner::DiagnosticEngine::calculate_health_score`]
/// without cloning `issues`.
fn health_score_after_repairs(issues: &[Issue]) -> u8 {
    let mut score: i32 = 100;
    for issue in issues {
        if !issue.is_fixed && !issue.will_repair() {
            match issue.severity {
                Severity::Critical => score -= 25,
                Severity::Warning => score -= 10,
                Severity::Info => score -= 2,
            }
        }
    }
    score.clamp(0, 100) as u8
}

impl App {
    pub fn repair_preview(&self) -> RepairPreview {
        let planned: Vec<&Issue> = self.issues.iter().filter(|i| i.will_repair()).collect();

        let mut benefits: Vec<Benefit> = planned.iter().filter_map(|i| Benefit::of(i)).collect();
        benefits.sort();
        benefits.dedup();

        RepairPreview {
            freed_bytes: planned.iter().filter_map(|i| i.reclaimable_bytes).sum(),
            // Prefer typed `frees_unmeasured`, falling back to legacy ID check
            // for snapshots saved before the field existed.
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
    use crate::engine::issue::RiskScore;

    const GB: u64 = 1024 * 1024 * 1024;

    fn issue(id: &str, severity: Severity) -> Issue {
        Issue::new(
            id,
            "module",
            id,
            "Category",
            severity,
            RiskScore::Low,
            "description",
            "details",
            "fix",
            vec![],
        )
    }

    fn app_with(issues: Vec<Issue>) -> App {
        let mut app = App::new();
        app.issues = issues;
        app
    }

    #[test]
    fn space_accounting_tracks_ticked_open_cleanups_and_unmeasured_flags() {
        let mut unticked =
            issue("sys_clean_recycle_bin", Severity::Info).with_reclaimable_bytes(5 * GB);
        unticked.is_selected = false;
        let mut done =
            issue("sys_clean_browser_cache", Severity::Info).with_reclaimable_bytes(3 * GB);
        done.is_fixed = true;
        let preview = app_with(vec![
            issue("storage_temp_bloat", Severity::Warning).with_reclaimable_bytes(7 * GB),
            issue("sys_clean_system_temp", Severity::Info).with_reclaimable_bytes(2 * GB),
            unticked,
            done,
        ])
        .repair_preview();
        assert_eq!(preview.freed_bytes, 9 * GB);
        assert!(!preview.frees_unmeasured);
        assert!(
            preview
                .space_line()
                .as_deref()
                .is_some_and(|s| s.contains("9.00 GB"))
        );

        // Mixed measured + unmeasured sets frees_unmeasured; unmeasured-only still reports space.
        let mixed = app_with(vec![
            issue("sys_clean_winsxs", Severity::Warning),
            issue("sys_clean_setup_logs", Severity::Info).with_reclaimable_bytes(158 * 1024 * 1024),
        ])
        .repair_preview();
        assert!(mixed.frees_unmeasured && mixed.freed_bytes == 158 * 1024 * 1024);
        assert!(
            mixed
                .space_line()
                .as_deref()
                .is_some_and(|s| s.contains("158.0 MB"))
        );

        let unmeasured_only =
            app_with(vec![issue("sys_clean_winsxs", Severity::Warning)]).repair_preview();
        assert!(unmeasured_only.frees_unmeasured && unmeasured_only.freed_bytes == 0);
        assert!(unmeasured_only.space_line().is_some());

        assert_eq!(
            app_with(vec![issue("net_dns_failure", Severity::Critical)])
                .repair_preview()
                .space_line(),
            None
        );
    }

    #[test]
    fn benefits_mapping_dedup_ordering_advice_and_health_forecast() {
        for (id, severity, expected) in [
            ("whea_storage_platform_error", Severity::Critical, None),
            ("wu_reboot_pending", Severity::Info, None),
            ("crash_bugcheck_history", Severity::Warning, None),
            ("sched_failing_foo", Severity::Info, None),
            (
                "restart_overdue",
                Severity::Warning,
                Some(Benefit::FreshStart),
            ),
            ("restart_overdue", Severity::Info, None),
            (
                "dev_failed_usb_vid_046d",
                Severity::Warning,
                Some(Benefit::Devices),
            ),
            ("dev_no_driver_acpi_amdi0204", Severity::Info, None),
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
            assert_eq!(Benefit::of(&issue(id, severity)), expected, "{id}");
        }

        // Deduplicated in fixed enum order; unticked & advice-only contribute neither benefit nor health.
        let ordered = app_with(vec![
            issue("net_dns_failure", Severity::Critical),
            issue("sys_sfc_corrupt", Severity::Critical),
            issue("tweak_svc_dhcp", Severity::Critical),
            issue("wu_svc_disabled_bits", Severity::Warning),
            issue("sys_dism_corrupt", Severity::Critical),
        ])
        .repair_preview();
        assert_eq!(
            ordered.benefits,
            vec![Benefit::Updates, Benefit::SystemFiles, Benefit::Internet]
        );

        let mut unticked = issue("dev_opengl_pci_ven_1002_dev_747e", Severity::Warning);
        unticked.is_selected = false;
        let mut advice =
            issue("dev_opengl_pci_ven_1002_dev_747e", Severity::Warning).with_advice_only();
        advice.is_selected = true;
        let preview = app_with(vec![
            issue("sys_dism_corrupt", Severity::Critical),
            unticked,
            advice,
        ])
        .repair_preview();
        assert_eq!(preview.benefits, vec![Benefit::SystemFiles]);
        // Both the unticked warning and the advice-only warning remain in health_after.
        assert_eq!(preview.health_after, 80);

        let mut rebooting =
            issue("pagefile_disabled", Severity::Critical).with_requires_reboot(true);
        rebooting.is_selected = true;
        let rb = app_with(vec![rebooting]).repair_preview();
        assert!(rb.needs_restart && rb.benefits == vec![Benefit::Memory]);
    }

    #[test]
    fn pace_classification_and_run_max_over_ticked_open_repairs() {
        assert!(Pace::Quick < Pace::Minutes && Pace::Minutes < Pace::Long);
        assert!(!Pace::Long.text().is_empty());

        for (id, expected) in [
            ("sys_dism_corrupt", Pace::Long),
            ("sys_sfc_corrupt", Pace::Long),
            ("storage_dirty_bit", Pace::Long),
            ("sys_clean_winsxs", Pace::Minutes),
            ("storage_temp_bloat", Pace::Quick),
            ("sys_clean_browser_cache", Pace::Quick),
            ("sys_clean_recycle_bin", Pace::Quick),
            ("net_dns_failure", Pace::Quick),
            ("sys_wmi_broken", Pace::Quick),
            ("dev_failed_usb_vid_046d", Pace::Quick),
            ("pagefile_disabled", Pace::Quick),
        ] {
            assert_eq!(Pace::of(&issue(id, Severity::Warning)), expected, "{id}");
        }

        let quick = || issue("storage_temp_bloat", Severity::Warning);
        assert_eq!(app_with(vec![quick()]).repair_preview().pace, Pace::Quick);
        assert_eq!(
            app_with(vec![quick(), issue("sys_clean_winsxs", Severity::Info)])
                .repair_preview()
                .pace,
            Pace::Minutes
        );
        assert_eq!(
            app_with(vec![
                issue("sys_clean_winsxs", Severity::Info),
                issue("sys_sfc_corrupt", Severity::Critical),
                quick(),
            ])
            .repair_preview()
            .pace,
            Pace::Long
        );

        let mut unticked = issue("sys_dism_corrupt", Severity::Critical);
        unticked.is_selected = false;
        let mut done = issue("sys_sfc_corrupt", Severity::Critical);
        done.is_fixed = true;
        assert_eq!(
            app_with(vec![quick(), unticked, done])
                .repair_preview()
                .pace,
            Pace::Quick
        );
    }

    #[test]
    fn typed_issue_metadata_takes_precedence_over_legacy_id_matching() {
        let custom = issue("brand_new_future_finding", Severity::Warning)
            .with_benefit(Benefit::Updates)
            .with_pace(Pace::Long)
            .with_frees_unmeasured(true)
            .with_deletes_files(true);
        assert_eq!(Benefit::of(&custom), Some(Benefit::Updates));
        assert_eq!(Pace::of(&custom), Pace::Long);
        assert!(custom.deletes_files);

        let preview = app_with(vec![custom]).repair_preview();
        assert_eq!(preview.benefits, vec![Benefit::Updates]);
        assert_eq!(preview.pace, Pace::Long);
        assert!(preview.frees_unmeasured);
    }
}
