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

    const GB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn the_space_is_what_the_ticked_cleanups_measured() {
        let mut unticked =
            issue("sys_clean_recycle_bin", Severity::Info).with_reclaimable_bytes(5 * GB);
        unticked.is_selected = false;
        let mut done =
            issue("sys_clean_browser_cache", Severity::Info).with_reclaimable_bytes(3 * GB);
        done.is_fixed = true;
        let app = app_with(vec![
            issue("storage_temp_bloat", Severity::Warning).with_reclaimable_bytes(7 * GB),
            issue("sys_clean_system_temp", Severity::Info).with_reclaimable_bytes(2 * GB),
            unticked,
            done,
        ]);

        let preview = app.repair_preview();
        assert_eq!(preview.freed_bytes, 9 * GB, "only what Repair would clean");
        assert_eq!(
            preview.space_line().as_deref(),
            Some("Frees about 9.00 GB of disk space")
        );
    }

    #[test]
    fn a_cleanup_it_cannot_size_makes_the_space_a_lower_bound() {
        let app = app_with(vec![
            issue("sys_clean_winsxs", Severity::Warning),
            issue("sys_clean_setup_logs", Severity::Info).with_reclaimable_bytes(158 * 1024 * 1024),
        ]);
        assert_eq!(
            app.repair_preview().space_line().as_deref(),
            Some("Frees at least 158.0 MB of disk space")
        );

        let app = app_with(vec![issue("sys_clean_winsxs", Severity::Warning)]);
        assert_eq!(
            app.repair_preview().space_line().as_deref(),
            Some("Frees disk space")
        );

        let app = app_with(vec![issue("net_dns_failure", Severity::Critical)]);
        assert_eq!(app.repair_preview().space_line(), None, "nothing to free");
    }

    /// A line only for a repair that changes what it names; recording a
    /// finding in the audit log improves nothing a user would notice.
    #[test]
    fn only_repairs_that_change_something_promise_something() {
        let app = app_with(vec![
            issue("whea_storage_platform_error", Severity::Critical),
            issue("wu_reboot_pending", Severity::Info),
            issue("crash_bugcheck_history", Severity::Warning),
            issue("sched_failing_foo", Severity::Info),
        ]);
        assert!(app.repair_preview().benefits.is_empty());
    }

    /// Advice is never repaired, so it is left in the health forecast even
    /// when something ticked it.
    #[test]
    fn advice_raises_no_health_forecast() {
        let mut advice = issue("storage_smart_warning", Severity::Warning).with_advice_only();
        advice.is_selected = true;
        let app = app_with(vec![advice]);
        assert_eq!(app.repair_preview().health_after, 90);
    }

    #[test]
    fn each_kind_of_benefit_is_listed_once_in_a_fixed_order() {
        let app = app_with(vec![
            issue("net_dns_failure", Severity::Critical),
            issue("sys_sfc_corrupt", Severity::Critical),
            issue("tweak_svc_dhcp", Severity::Critical),
            issue("wu_svc_disabled_bits", Severity::Warning),
            issue("sys_dism_corrupt", Severity::Critical),
        ]);
        assert_eq!(
            app.repair_preview().benefits,
            vec![Benefit::Updates, Benefit::SystemFiles, Benefit::Internet]
        );
    }

    #[test]
    fn an_overdue_restart_promises_a_fresh_start_only_when_it_changes_one() {
        assert_eq!(
            Benefit::of(&issue("restart_overdue", Severity::Warning)),
            Some(Benefit::FreshStart)
        );
        assert_eq!(Benefit::of(&issue("restart_overdue", Severity::Info)), None);
    }

    #[test]
    fn a_stopped_device_promises_a_restart_and_a_missing_driver_nothing() {
        assert_eq!(
            Benefit::of(&issue("dev_failed_usb_vid_046d", Severity::Warning)),
            Some(Benefit::Devices)
        );
        assert_eq!(
            Benefit::of(&issue("dev_no_driver_acpi_amdi0204", Severity::Info)),
            None
        );
    }

    /// Unticked, and advice where WinMedic has no file to point it at: only a
    /// repair the user ticked promises anything.
    #[test]
    fn a_ticked_opengl_repair_promises_working_opengl() {
        let id = "dev_opengl_pci_ven_1002_dev_747e";
        assert_eq!(
            Benefit::of(&issue(id, Severity::Warning)),
            Some(Benefit::OpenGl)
        );
        let mut unticked = issue(id, Severity::Warning);
        unticked.is_selected = false;
        let advice = issue(id, Severity::Warning).with_advice_only();
        assert!(
            app_with(vec![unticked, advice])
                .repair_preview()
                .benefits
                .is_empty()
        );
    }

    #[test]
    fn health_after_is_the_score_once_every_ticked_repair_worked() {
        let mut unticked = issue("restart_overdue", Severity::Warning);
        unticked.is_selected = false;
        let app = app_with(vec![
            issue("sys_dism_corrupt", Severity::Critical),
            issue("storage_temp_bloat", Severity::Warning),
            unticked,
        ]);
        assert_eq!(
            app.repair_preview().health_after,
            90,
            "only the unticked warning is left"
        );
    }

    /// Windows goes on installing updates while 'Check for updates' is
    /// switched off, so giving the button back does not make Windows Update
    /// work again.
    #[test]
    fn only_a_policy_that_stops_updates_promises_working_updates() {
        assert_eq!(
            Benefit::of(&issue(
                crate::modules::tweaks::WU_CHECK_HIDDEN,
                Severity::Info
            )),
            None
        );
        assert_eq!(
            Benefit::of(&issue("tweak_policy_wu_blocked", Severity::Critical)),
            Some(Benefit::Updates)
        );
    }

    /// The four repairs that run a servicing tool, each for as long as it
    /// needs; everything else is done within seconds.
    #[test]
    fn every_repair_that_takes_minutes_is_known_as_one() {
        for id in ["sys_dism_corrupt", "sys_sfc_corrupt", "storage_dirty_bit"] {
            assert_eq!(Pace::of(&issue(id, Severity::Critical)), Pace::Long, "{id}");
        }
        assert_eq!(
            Pace::of(&issue("sys_clean_winsxs", Severity::Info)),
            Pace::Minutes
        );
        for id in [
            "storage_temp_bloat",
            "sys_clean_browser_cache",
            "sys_clean_recycle_bin",
            "net_dns_failure",
            "sys_wmi_broken",
            "dev_failed_usb_vid_046d",
            "pagefile_disabled",
        ] {
            assert_eq!(Pace::of(&issue(id, Severity::Warning)), Pace::Quick, "{id}");
        }
    }

    /// The run takes as long as its slowest repair, and only a repair the
    /// next run makes counts.
    #[test]
    fn a_run_is_as_slow_as_its_slowest_ticked_repair() {
        let pace = |issues: Vec<Issue>| app_with(issues).repair_preview().pace;
        let quick = || issue("storage_temp_bloat", Severity::Warning);

        assert_eq!(pace(vec![quick()]), Pace::Quick);
        assert_eq!(
            pace(vec![quick(), issue("sys_clean_winsxs", Severity::Info)]),
            Pace::Minutes
        );
        assert_eq!(
            pace(vec![
                issue("sys_clean_winsxs", Severity::Info),
                issue("sys_sfc_corrupt", Severity::Critical),
                quick(),
            ]),
            Pace::Long
        );

        let mut unticked = issue("sys_dism_corrupt", Severity::Critical);
        unticked.is_selected = false;
        let mut done = issue("sys_sfc_corrupt", Severity::Critical);
        done.is_fixed = true;
        assert_eq!(pace(vec![quick(), unticked, done]), Pace::Quick);
    }

    /// No number a run could pass: DISM is given an hour, and a promise of
    /// thirty minutes that it breaks would be the thing that frightens.
    #[test]
    fn the_slow_run_names_no_end() {
        assert_eq!(
            Pace::Long.text(),
            "The repair can take 15 minutes or longer."
        );
        assert!(Pace::Quick < Pace::Minutes && Pace::Minutes < Pace::Long);
    }

    #[test]
    fn a_ticked_repair_that_needs_a_restart_says_so() {
        let mut rebooting =
            issue("pagefile_disabled", Severity::Critical).with_requires_reboot(true);
        rebooting.is_selected = true;
        let app = app_with(vec![rebooting]);
        let preview = app.repair_preview();
        assert!(preview.needs_restart);
        assert_eq!(preview.benefits, vec![Benefit::Memory]);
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
        assert!(crate::gui::views::home::deletes_files(&custom));

        let app = app_with(vec![custom]);
        let preview = app.repair_preview();
        assert_eq!(preview.benefits, vec![Benefit::Updates]);
        assert_eq!(preview.pace, Pace::Long);
        assert!(preview.frees_unmeasured);
    }
}
